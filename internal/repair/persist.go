package repair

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

// lastApplyFile is the name SaveReport writes and LoadReport reads inside a
// state directory.
const lastApplyFile = "last-apply.json"

// SaveReport writes r to dir/last-apply.json atomically: a uniquely-named temp
// file in dir is written, fsynced, renamed over the target, and dir itself is
// fsynced so the rename survives a crash. A reader therefore sees either the
// previous report or the new one in full, never a half-written file. dir is
// created if missing.
//
// The file holds mode 0600, not scan's 0644: this report describes a WRITE --
// which folder had which permissions forced on it, when -- and the GUI keeps it
// on a shared workstation. Same durable idiom as internal/scan and
// internal/partition (temp file in the target directory, fsync the bytes,
// rename, fsync the directory); the temp name carries random bytes so two saves
// into one directory never collide.
func SaveReport(dir string, r Report) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("repair: marshal report: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("repair: create dir: %w", err)
	}
	return writeAtomic(filepath.Join(dir, lastApplyFile), data)
}

// LoadReport reads dir/last-apply.json. The bool is false (with a nil error)
// when no apply has been saved yet. A file that is present but unparseable is
// reported as an error, not as a zero Report: a caller must not mistake a
// corrupt report for "nothing was written."
func LoadReport(dir string) (Report, bool, error) {
	path := filepath.Join(dir, lastApplyFile)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Report{}, false, nil
		}
		return Report{}, false, fmt.Errorf("repair: read %s: %w", path, err)
	}
	var r Report
	if err := json.Unmarshal(data, &r); err != nil {
		return Report{}, false, fmt.Errorf("repair: parse %s: %w", path, err)
	}
	return r, true, nil
}

// writeAtomic mirrors scan's durable-save idiom with one change: the file is
// created 0600 because this report describes a write.
func writeAtomic(path string, data []byte) error {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return err
	}
	tmp := path + "." + hex.EncodeToString(b[:]) + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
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
