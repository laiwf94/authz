package events

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// Producer cursors.
//
// A producer that reads events from a feed of its own (the relationship
// change feed, the audit chain) must queue each of them once, even when it
// crashes between publishing and recording how far it got, and even when
// several copies of it run (replicas, a new leader taking over). It keeps
// its position in the feed as a cursor in the bus, under a source name,
// and publishes with PublishAt, which moves the cursor in the same commit
// that queues the events, on the condition that the cursor is still where
// the producer read it. Either the events are queued and the cursor moved,
// or neither: a producer that restarts reads the cursor and carries on
// from it, and of two producers that read the same position only the
// first to commit queues anything; the other gets ErrCursorMoved and
// reads the cursor again.
//
// A cursor is the producer's own bytes, up to MaxCursorLen, compared byte
// for byte; the bus does not interpret it.

// MaxCursorLen is the longest cursor PublishAt records.
const MaxCursorLen = 256

// ErrCursorMoved is returned by PublishAt when the producer's cursor is no
// longer where the caller said it was: another producer of the source
// published first. Nothing was queued.
var ErrCursorMoved = errors.New("events: cursor moved")

func cursorKey(source string) []byte { return storage.SpaceEvents.Key("p", source) }

// validSource checks a producer's source name: 1 to MaxIDLen bytes of
// printable ASCII without spaces, as event IDs are.
func validSource(source string) error {
	if source == "" || len(source) > MaxIDLen {
		return fmt.Errorf("%w: source must be 1 to %d bytes", ErrInvalid, MaxIDLen)
	}
	for i := 0; i < len(source); i++ {
		if c := source[i]; c <= ' ' || c >= 0x7f {
			return fmt.Errorf("%w: source %q: use printable ASCII without spaces", ErrInvalid, source)
		}
	}
	return nil
}

// cursorMove is a PublishAt's condition and update of one cursor.
type cursorMove struct {
	source   string
	key      []byte
	from, to []byte
}

// check reads the cursor at r and returns its ModRevision (0 when it has
// none), or ErrCursorMoved when it is not at from.
func (c *cursorMove) check(r storage.Reader) (storage.Revision, error) {
	it, ok, err := r.Get(c.key)
	if err != nil {
		return 0, err
	}
	var at []byte
	if ok {
		at = it.Value
	}
	if ok != (c.from != nil) || !bytes.Equal(at, c.from) {
		return 0, fmt.Errorf("%w: source %s is at %x, not %x", ErrCursorMoved, c.source, at, c.from)
	}
	if !ok {
		return 0, nil
	}
	return it.ModRevision, nil
}

// still says the move leaves the cursor where it is.
func (c *cursorMove) still() bool { return c.from != nil && bytes.Equal(c.from, c.to) }

// Cursor returns where a producer's cursor is: the bytes the last
// PublishAt for source moved it to, or nil when no PublishAt has.
func (b *Bus) Cursor(source string) ([]byte, error) {
	if err := validSource(source); err != nil {
		return nil, err
	}
	r, err := b.head()
	if err != nil {
		return nil, err
	}
	it, ok, err := r.Get(cursorKey(source))
	if err != nil || !ok {
		return nil, err
	}
	return bytes.Clone(it.Value), nil
}

// PublishAt is Publish for a producer that reads its events from a feed:
// in the same commit that queues evs, it moves the source's cursor from
// from to to, on the condition that the cursor is at from (nil: the source
// has no cursor yet). When it is not, nothing is queued and PublishAt
// returns ErrCursorMoved; the caller reads Cursor again and carries on
// from there. With no events, PublishAt only moves the cursor. to must be
// 1 to MaxCursorLen bytes.
func (b *Bus) PublishAt(ctx context.Context, source string, from, to []byte, evs ...Event) (Receipt, error) {
	if err := validSource(source); err != nil {
		return Receipt{}, err
	}
	if len(to) == 0 || len(to) > MaxCursorLen || len(from) > MaxCursorLen {
		return Receipt{}, fmt.Errorf("%w: source %s: a cursor must be 1 to %d bytes", ErrInvalid, source, MaxCursorLen)
	}
	if from != nil && len(from) == 0 {
		return Receipt{}, fmt.Errorf("%w: source %s: an empty from cursor; use nil for none", ErrInvalid, source)
	}
	return b.publish(ctx, &cursorMove{source: source, key: cursorKey(source), from: from, to: bytes.Clone(to)}, evs)
}
