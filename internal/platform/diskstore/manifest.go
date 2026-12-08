package diskstore

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"

	"github.com/laiwf94/authz/internal/platform/storage"
)

// The manifest names the segments that make up the store, the level each
// one is in, the newest revision the segments hold and the revision below
// which compactions have dropped versions. It is rewritten whole for every
// flush and compaction: written to MANIFEST.tmp, fsynced, renamed over
// MANIFEST and the directory fsynced, so a crash leaves either the old
// manifest or the new one. A segment file the manifest does not name is
// left over from a flush or compaction that did not finish and is removed
// by Open.
//
//	magic "azjmanf1" | segRev uvarint | gcRev uvarint | n uvarint |
//	(level uvarint | seq uvarint)* | crc32c uint32 (little-endian, of all before it)
const (
	manifestName  = "MANIFEST"
	manifestMagic = "azjmanf1"
	// maxLevels bounds the level numbers a manifest may hold.
	maxLevels = 32
)

var crcTable = crc32.MakeTable(crc32.Castagnoli)

// createManifest creates the temporary manifest; a hook for tests.
var createManifest = func(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
}

// manifestFile is one segment as the manifest lists it.
type manifestFile struct {
	level int
	seq   uint64
}

// manifest is the decoded MANIFEST.
type manifest struct {
	segRev storage.Revision // the newest revision in a segment
	gcRev  storage.Revision // versions only revisions below it need may be gone
	files  []manifestFile
}

func (m manifest) encode() []byte {
	b := []byte(manifestMagic)
	b = binary.AppendUvarint(b, uint64(m.segRev))
	b = binary.AppendUvarint(b, uint64(m.gcRev))
	b = binary.AppendUvarint(b, uint64(len(m.files)))
	for _, f := range m.files {
		b = binary.AppendUvarint(b, uint64(f.level))
		b = binary.AppendUvarint(b, f.seq)
	}
	return binary.LittleEndian.AppendUint32(b, crc32.Checksum(b, crcTable))
}

var errManifest = errors.New("malformed manifest")

func decodeManifest(b []byte) (manifest, error) {
	if len(b) < len(manifestMagic)+4 || string(b[:len(manifestMagic)]) != manifestMagic {
		return manifest{}, errManifest
	}
	body := b[:len(b)-4]
	if crc32.Checksum(body, crcTable) != binary.LittleEndian.Uint32(b[len(b)-4:]) {
		return manifest{}, fmt.Errorf("%w: checksum mismatch", errManifest)
	}
	d := decoder{b: body[len(manifestMagic):]}
	var m manifest
	m.segRev = storage.Revision(d.uvarint())
	m.gcRev = storage.Revision(d.uvarint())
	n := d.uvarint()
	if n > uint64(len(d.b)) {
		return manifest{}, errManifest
	}
	seen := make(map[uint64]bool, n)
	for i := uint64(0); i < n && d.err == nil; i++ {
		f := manifestFile{level: int(min(d.uvarint(), maxLevels)), seq: d.uvarint()}
		if f.level >= maxLevels || seen[f.seq] {
			return manifest{}, errManifest
		}
		seen[f.seq] = true
		m.files = append(m.files, f)
	}
	if d.err != nil || len(d.b) != 0 {
		return manifest{}, errManifest
	}
	return m, nil
}

// readManifest reads dir's manifest; ok is false when there is none.
func readManifest(dir string) (m manifest, ok bool, err error) {
	b, err := os.ReadFile(filepath.Join(dir, manifestName))
	if errors.Is(err, os.ErrNotExist) {
		return manifest{}, false, nil
	}
	if err != nil {
		return manifest{}, false, err
	}
	if m, err = decodeManifest(b); err != nil {
		return manifest{}, false, fmt.Errorf("%w: %s: %w", ErrCorrupt, manifestName, err)
	}
	return m, true, nil
}

// writeManifest makes m the directory's manifest. When it fails after the
// rename, the directory may hold either manifest after a crash; renamed
// says so, and the caller must then keep every file either one names
// until a later manifest is written.
func writeManifest(dir string, m manifest) (renamed bool, err error) {
	final := filepath.Join(dir, manifestName)
	tmp := final + ".tmp"
	removeFile(tmp)
	f, err := createManifest(tmp)
	if err != nil {
		return false, fmt.Errorf("diskstore: writing the manifest: %w", err)
	}
	_, err = f.Write(m.encode())
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = renameFile(tmp, final)
	}
	if err != nil {
		removeFile(tmp)
		return false, fmt.Errorf("diskstore: writing the manifest: %w", err)
	}
	if err := syncDir(dir); err != nil {
		return true, fmt.Errorf("diskstore: writing the manifest: %w", err)
	}
	return true, nil
}
