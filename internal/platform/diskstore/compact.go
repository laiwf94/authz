package diskstore

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"time"

	"github.com/laiwf94/authz/internal/platform/segment"
	"github.com/laiwf94/authz/internal/platform/storage"
)

// compactionStats counts finished compactions. Guarded by the store's mu.
type compactionStats struct {
	count         uint64
	read, written int64
}

// errClosing stops a compaction when the store closes.
var errClosing = errors.New("diskstore: store is closing")

// kickCompactor wakes the compactor.
func (s *Store) kickCompactor() {
	select {
	case s.cwork <- struct{}{}:
	default:
	}
}

// compactLoop runs compactions while a level needs one, retrying a failed
// one with a backoff.
func (s *Store) compactLoop() {
	defer close(s.cdone)
	backoff := flushRetry
	for {
		select {
		case <-s.quit:
			return
		case <-s.cwork:
		}
		if s.opts.DisableAutoCompaction {
			continue
		}
		for {
			did, err := s.compactOnce()
			if errors.Is(err, errClosing) {
				return
			}
			s.mu.Lock()
			if err != nil && !s.closed {
				s.compactErr = err
			} else if did {
				s.compactErr = nil
			}
			s.signalLocked()
			s.mu.Unlock()
			if err == nil {
				backoff = flushRetry
				if !did {
					break
				}
				continue
			}
			t := time.NewTimer(backoff)
			select {
			case <-s.quit:
				t.Stop()
				return
			case <-s.cwork:
			case <-t.C:
			}
			t.Stop()
			backoff = min(2*backoff, maxFlushRetry)
		}
	}
}

// compaction is a planned merge of some segments into level out.
type compaction struct {
	v      *version // referenced while the compaction runs
	out    int      // the output level, at least 1
	inputs [][]*table
	// from[i] is the level inputs[i] comes from.
	from []int
	// move is set when the single input is moved down unchanged.
	move bool
	// lower is every level below out, to tell whether a key has older
	// versions that a deletion marker must keep hidden.
	lower [][]*table
	gcRev storage.Revision
}

func (c *compaction) all() []*table {
	var ts []*table
	for _, in := range c.inputs {
		ts = append(ts, in...)
	}
	return ts
}

// levelTarget is the size level (1 or lower) may grow to before it is
// compacted; the last level has no limit.
func (s *Store) levelTarget(level int) float64 {
	if level >= s.opts.MaxLevels {
		return 0
	}
	t := float64(s.opts.BaseLevelSize)
	for i := 1; i < level; i++ {
		t *= float64(s.opts.LevelMultiplier)
	}
	return t
}

func levelBytes(lv []*table) int64 {
	var n int64
	for _, t := range lv {
		n += t.info.Size
	}
	return n
}

// keyRange returns the smallest and largest keys of ts.
func keyRange(ts []*table) (lo, hi []byte) {
	for i, t := range ts {
		if i == 0 || bytes.Compare(t.info.Smallest, lo) < 0 {
			lo = t.info.Smallest
		}
		if i == 0 || bytes.Compare(t.info.Largest, hi) > 0 {
			hi = t.info.Largest
		}
	}
	return lo, hi
}

// overlapping returns the segments of a sorted level that hold keys
// between lo and hi.
func overlapping(level []*table, lo, hi []byte) []*table {
	i := sort.Search(len(level), func(i int) bool { return bytes.Compare(level[i].info.Largest, lo) >= 0 })
	j := i
	for j < len(level) && bytes.Compare(level[j].info.Smallest, hi) <= 0 {
		j++
	}
	return level[i:j]
}

// pick chooses the next compaction for version v, or returns nil when no
// level needs one: level 0 with L0Trigger segments, or the level most
// over its size. The caller holds compactMu.
func (s *Store) pick(v *version, gcRev storage.Revision) *compaction {
	best, score := -1, 1.0
	if n := float64(len(v.l0)) / float64(s.opts.L0Trigger); n >= score {
		best, score = 0, n
	}
	for i, lv := range v.levels {
		if target := s.levelTarget(i + 1); target > 0 {
			if n := float64(levelBytes(lv)) / target; n > score {
				best, score = i+1, n
			}
		}
	}
	if best < 0 {
		return nil
	}
	c := &compaction{v: v, out: best + 1, gcRev: gcRev}
	var top []*table
	if best == 0 {
		top = slices.Clone(v.l0)
	} else {
		// The first segment after the one this level last compacted.
		lv := v.levels[best-1]
		i := 0
		if p := s.pointers[best]; p != nil {
			i = sort.Search(len(lv), func(i int) bool { return bytes.Compare(lv[i].info.Smallest, p) > 0 })
			if i == len(lv) {
				i = 0
			}
		}
		top = []*table{lv[i]}
	}
	lo, hi := keyRange(top)
	c.inputs = [][]*table{top}
	c.from = []int{best}
	if c.out-1 < len(v.levels) {
		if next := overlapping(v.levels[c.out-1], lo, hi); len(next) > 0 {
			c.inputs = append(c.inputs, slices.Clone(next))
			c.from = append(c.from, c.out)
		}
	}
	if c.out < len(v.levels) {
		c.lower = v.levels[c.out:]
	}
	// A lone segment that overlaps nothing below and holds nothing at or
	// below the minimum revision is moved down as it is.
	if len(c.inputs) == 1 && len(top) == 1 && top[0].info.MinRev > uint64(gcRev) {
		c.move = true
	}
	return c
}

// compactOnce runs one compaction if a level needs one.
func (s *Store) compactOnce() (bool, error) {
	s.compactMu.Lock()
	defer s.compactMu.Unlock()
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return false, errClosing
	}
	v, gcRev := s.cur, s.minRev
	v.refs.Add(1)
	s.mu.RUnlock()
	defer v.unref()
	c := s.pick(v, gcRev)
	if c == nil {
		return false, nil
	}
	return true, s.run(c)
}

// CompactAll merges every segment into the lowest level that holds one
// (level 1 at least), dropping every version that no revision from the
// minimum revision on needs. It does not flush the memtables.
func (s *Store) CompactAll() error {
	s.compactMu.Lock()
	defer s.compactMu.Unlock()
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return storage.ErrClosed
	}
	v, gcRev := s.cur, s.minRev
	v.refs.Add(1)
	s.mu.RUnlock()
	defer v.unref()
	c := &compaction{v: v, out: 1, gcRev: gcRev}
	if len(v.l0) > 0 {
		c.inputs = append(c.inputs, slices.Clone(v.l0))
		c.from = append(c.from, 0)
	}
	for i, lv := range v.levels {
		if len(lv) > 0 {
			c.inputs = append(c.inputs, slices.Clone(lv))
			c.from = append(c.from, i+1)
			c.out = i + 1
		}
	}
	if len(c.inputs) == 0 {
		return nil
	}
	err := s.run(c)
	if errors.Is(err, errClosing) {
		return storage.ErrClosed
	}
	return err
}

// run carries out c: it writes the merged segments, names them in a new
// manifest in place of the inputs and installs them. The caller holds
// compactMu.
func (s *Store) run(c *compaction) error {
	var outs []*table
	if !c.move {
		var err error
		if outs, err = s.merge(c); err != nil {
			return err
		}
	}
	paths := make([]string, len(outs))
	for i, t := range outs {
		paths[i] = t.path
	}
	release := func() {
		for _, t := range outs {
			t.f.Close()
		}
	}
	if len(outs) > 0 {
		if err := syncDir(s.dir); err != nil {
			release()
			for _, p := range paths {
				os.Remove(p)
			}
			return fmt.Errorf("diskstore: compaction: %w", err)
		}
	}

	inputs := c.all()
	gone := make(map[*table]bool, len(inputs))
	for _, t := range inputs {
		gone[t] = true
	}
	moved := map[*table]bool{}
	if c.move {
		moved[inputs[0]] = true
	}

	s.manMu.Lock()
	defer s.manMu.Unlock()
	// Flushes may have added level-0 segments since the compaction was
	// planned; nothing else changes the segments.
	s.mu.RLock()
	cur := s.cur
	s.mu.RUnlock()
	l0 := slices.DeleteFunc(slices.Clone(cur.l0), func(t *table) bool { return gone[t] })
	levels := make([][]*table, max(len(cur.levels), c.out))
	for i := range levels {
		if i < len(cur.levels) {
			levels[i] = slices.DeleteFunc(slices.Clone(cur.levels[i]), func(t *table) bool { return gone[t] })
		}
	}
	add := outs
	if c.move {
		add = inputs
	}
	lv := append(levels[c.out-1], add...)
	slices.SortFunc(lv, func(a, b *table) int { return bytes.Compare(a.info.Smallest, b.info.Smallest) })
	levels[c.out-1] = lv

	// The manifest is edited, not rebuilt from the version: a flush that
	// ended as the store closed names a segment no version holds.
	goneSeq := make(map[uint64]bool, len(inputs))
	for _, t := range inputs {
		goneSeq[t.seq] = true
	}
	man := s.man
	man.gcRev = max(man.gcRev, c.gcRev)
	man.files = slices.DeleteFunc(slices.Clone(man.files), func(f manifestFile) bool { return goneSeq[f.seq] })
	for _, t := range add {
		man.files = append(man.files, manifestFile{level: c.out, seq: t.seq})
	}
	if err := s.saveManifest(man, paths...); err != nil {
		release()
		return fmt.Errorf("diskstore: compaction: %w", err)
	}

	var read, written int64
	for _, t := range inputs {
		read += t.info.Size
		if !moved[t] {
			t.obsolete.Store(true)
		}
	}
	for _, t := range outs {
		written += t.info.Size
	}
	if top := c.inputs[0]; c.from[0] > 0 && len(top) == 1 {
		s.pointers[c.from[0]] = bytes.Clone(top[0].info.Largest)
	}
	s.mu.Lock()
	ov := s.cur
	s.cur = newVersion(ov.mems, l0, levels)
	if c.move {
		read, written = 0, 0
	}
	s.cstats.count++
	s.cstats.read += read
	s.cstats.written += written
	s.mu.Unlock()
	for _, t := range outs {
		t.unref() // the version holds them now
	}
	ov.unref()
	return nil
}

// merge writes the inputs' versions that the minimum revision on still
// needs to new segments, cut at key boundaries near TargetFileSize.
func (s *Store) merge(c *compaction) (_ []*table, err error) {
	h := &entryHeap{}
	for i, in := range c.inputs {
		if c.from[i] == 0 {
			for _, t := range in {
				h.add(segIter{t.r.NewIter()})
			}
		} else {
			h.add(&levelIter{level: in})
		}
	}
	if h.err != nil {
		return nil, fmt.Errorf("diskstore: compaction: %w", h.err)
	}
	h.init()

	var out *output
	var outs []*table
	var size int64
	defer func() {
		if err != nil {
			if out != nil {
				out.abort()
			}
			for _, t := range outs {
				t.f.Close()
				os.Remove(t.path)
			}
		}
	}()
	finish := func() error {
		t, err := out.finish(nil)
		out = nil
		if err != nil {
			return err
		}
		outs = append(outs, t)
		return nil
	}
	var last []byte
	seen, settled := false, false
	gc := uint64(c.gcRev)
	n := 0
	for h.valid() {
		if n++; n%1024 == 0 {
			select {
			case <-s.quit:
				return nil, errClosing
			default:
			}
		}
		e := h.top()
		newKey := !seen || !bytes.Equal(e.Key, last)
		if newKey {
			last = append(last[:0], e.Key...)
			seen, settled = true, false
		}
		keep := true
		switch {
		case settled:
			keep = false // older than the newest version at or below gcRev
		case e.Rev <= gc:
			settled = true
			keep = !e.Deleted || c.olderBelow(e.Key)
		}
		if keep {
			if newKey && out != nil && size >= s.opts.TargetFileSize {
				if err := finish(); err != nil {
					return nil, fmt.Errorf("diskstore: compaction: %w", err)
				}
			}
			if out == nil {
				if out, err = s.newOutput(); err != nil {
					return nil, fmt.Errorf("diskstore: compaction: %w", err)
				}
				size = 0
			}
			if err := out.w.Add(e); err != nil {
				return nil, fmt.Errorf("diskstore: compaction: %w", err)
			}
			size += int64(len(e.Key) + len(e.Value) + 8)
		}
		h.next()
	}
	if h.err != nil {
		return nil, fmt.Errorf("diskstore: compaction: %w", h.err)
	}
	if out != nil {
		if err := finish(); err != nil {
			return nil, fmt.Errorf("diskstore: compaction: %w", err)
		}
	}
	return outs, nil
}

// olderBelow reports whether a level below the output may hold older
// versions of key.
func (c *compaction) olderBelow(key []byte) bool {
	for _, lv := range c.lower {
		if find(lv, key) != nil {
			return true
		}
	}
	return false
}

// entryHeap merges sources into one run of every version in internal-key
// order.
type entryHeap struct {
	h   []*cursor
	err error
}

func (m *entryHeap) add(src source) {
	if src.first() {
		m.h = append(m.h, &cursor{src: src, e: src.entry()})
	} else if err := src.err(); err != nil && m.err == nil {
		m.err = err
	}
}

func (m *entryHeap) init() {
	for i := len(m.h)/2 - 1; i >= 0; i-- {
		m.down(i)
	}
}

func (m *entryHeap) valid() bool { return len(m.h) > 0 && m.err == nil }

func (m *entryHeap) top() segment.Entry { return m.h[0].e }

func (m *entryHeap) less(a, b *cursor) bool {
	return segment.Compare(a.e.Key, a.e.Rev, b.e.Key, b.e.Rev) < 0
}

func (m *entryHeap) down(i int) {
	n := len(m.h)
	for {
		l := 2*i + 1
		if l >= n {
			return
		}
		j := l
		if r := l + 1; r < n && m.less(m.h[r], m.h[l]) {
			j = r
		}
		if !m.less(m.h[j], m.h[i]) {
			return
		}
		m.h[i], m.h[j] = m.h[j], m.h[i]
		i = j
	}
}

func (m *entryHeap) next() {
	c := m.h[0]
	if c.src.next() {
		c.e = c.src.entry()
	} else {
		if err := c.src.err(); err != nil && m.err == nil {
			m.err = err
		}
		last := len(m.h) - 1
		m.h[0] = m.h[last]
		m.h = m.h[:last]
	}
	if len(m.h) > 0 {
		m.down(0)
	}
}

// levelIter walks the segments of one sorted level as one source.
type levelIter struct {
	level []*table
	i     int
	it    *segment.Iter
	e     error
}

// open makes segment i current; false when there is none.
func (l *levelIter) open(i int) bool {
	l.i = i
	if i >= len(l.level) {
		l.it = nil
		return false
	}
	l.it = l.level[i].r.NewIter()
	return true
}

// settle moves on to the following segments while the current one is
// exhausted.
func (l *levelIter) settle(ok bool) bool {
	for !ok {
		if err := l.it.Err(); err != nil {
			l.e = fmt.Errorf("diskstore: segment %d: %w", l.level[l.i].seq, err)
			return false
		}
		if !l.open(l.i + 1) {
			return false
		}
		ok = l.it.First()
	}
	return true
}

func (l *levelIter) first() bool {
	if !l.open(0) {
		return false
	}
	return l.settle(l.it.First())
}

func (l *levelIter) seek(key []byte, rev uint64) bool {
	i := sort.Search(len(l.level), func(i int) bool { return bytes.Compare(l.level[i].info.Largest, key) >= 0 })
	if !l.open(i) {
		return false
	}
	return l.settle(l.it.Seek(key, rev))
}

func (l *levelIter) next() bool {
	if l.it == nil {
		return false
	}
	return l.settle(l.it.Next())
}

func (l *levelIter) entry() segment.Entry { return l.it.Entry() }
func (l *levelIter) err() error           { return l.e }
