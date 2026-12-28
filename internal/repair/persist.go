package repair

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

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

// renameFile is the seam over os.Rename (tests inject a failing first
// attempt). renameAttempts/renameBackoff bound the replace retry: on Windows a
// concurrent reader holding last-apply.json open can block the atomic replace
// for a moment, and one refused rename would otherwise throw away a report the
// apply just earned. The retry is short and few -- a transient share-violation
// clears; anything past it is a real problem the caller must see.
var (
	renameFile     = os.Rename
	renameAttempts = 4
	renameBackoff  = 50 * time.Millisecond
)

// writeAtomic mirrors scan's durable-save idiom with two changes: the file is
// created 0600 because this report describes a write, and the replace retries
// (see renameAttempts). If the replace still fails, the new report is kept
// beside the target as path+".new" so the run's record survives for the
// operator, and the error says where it is.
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
	if err := replaceReport(tmp, path); err != nil {
		return err
	}
	return fsync.SyncDir(filepath.Dir(path))
}

// replaceReport renames tmp over path with a short bounded retry, and on final
// failure parks the new report at path+".new" rather than deleting it: the
// write this report describes happened, and losing its record is a worse
// outcome than an untidy directory.
func replaceReport(tmp, path string) error {
	var err error
	for i := 0; i < renameAttempts; i++ {
		if i > 0 {
			time.Sleep(time.Duration(i) * renameBackoff)
		}
		if err = renameFile(tmp, path); err == nil {
			return nil
		}
	}
	keep := path + ".new"
	if keepErr := renameFile(tmp, keep); keepErr != nil {
		os.Remove(tmp)
		return fmt.Errorf("repair: replace %s: %w (and the copy to %s failed: %v)", path, err, keep, keepErr)
	}
	return fmt.Errorf("repair: could not replace %s after %d attempts (a reader may hold it open); the new report is kept at %s", path, renameAttempts, keep)
}
