package scan

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/fsync"
)

// lastScanFile is the name Save writes and Load reads inside a state directory.
const lastScanFile = "last-scan.json"

// Save writes r to dir/last-scan.json atomically: a uniquely-named temp file in
// dir is written, fsynced, renamed over the target, and dir itself is fsynced so
// the rename survives a crash. A reader therefore sees either the previous report
// or the new one in full, never a half-written file. dir is created if missing.
func Save(dir string, r Report) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("scan: marshal report: %w", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("scan: create dir: %w", err)
	}
	return writeAtomic(filepath.Join(dir, lastScanFile), data)
}

// Load reads dir/last-scan.json. The bool is false (with a nil error) when no scan
// has been saved yet. A file that is present but unparseable is reported as an
// error, not as a zero Report: a caller must not mistake a corrupt report for "no
// mismatches."
func Load(dir string) (Report, bool, error) {
	path := filepath.Join(dir, lastScanFile)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Report{}, false, nil
		}
		return Report{}, false, fmt.Errorf("scan: read %s: %w", path, err)
	}
	var r Report
	if err := json.Unmarshal(data, &r); err != nil {
		return Report{}, false, fmt.Errorf("scan: parse %s: %w", path, err)
	}
	return r, true, nil
}

// writeAtomic mirrors the durable-save idiom used by internal/partition: temp file
// in the target directory, fsync the bytes, rename, fsync the directory. The temp
// name carries random bytes so two Saves into one directory never collide.
func writeAtomic(path string, data []byte) error {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return err
	}
	tmp := path + "." + hex.EncodeToString(b[:]) + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return fsync.SyncDir(filepath.Dir(path))
}
