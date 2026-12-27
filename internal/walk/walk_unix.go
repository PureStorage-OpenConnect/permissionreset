//go:build unix

package walk

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
)

func isDescriptorExhaustion(err error) bool {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno == syscall.EMFILE || errno == syscall.ENFILE
	}
	return false
}

// Stat fills in IsDir and Mode for an entry that was streamed without a stat.
// Returns false if the path could not be stat'ed (e.g. removed mid-run).
func (e *Entry) Stat() bool {
	if !e.NeedStat {
		return true
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(e.Path, &st); err != nil {
		return false
	}
	e.IsDir = st.Mode&syscall.S_IFMT == syscall.S_IFDIR
	e.IsSymlink = st.Mode&syscall.S_IFMT == syscall.S_IFLNK
	e.Mode = uint32(st.Mode) & 07777
	e.NeedStat = false
	return true
}

// ParallelWalk enumerates using concurrent goroutines doing readdir.
// No GIL means this can saturate NFS metadata ops from Go alone.
func ParallelWalk(root string, ch chan<- Entry, concurrency int, errs *WalkErrors, opts *WalkOptions) error {
	var wg sync.WaitGroup
	tokens := make(chan struct{}, concurrency)

	var rootDev uint64
	if opts != nil && opts.OneFilesystem {
		var rst syscall.Stat_t
		if err := syscall.Stat(root, &rst); err != nil {
			return fmt.Errorf("stat root for device ID: %w", err)
		}
		rootDev = uint64(rst.Dev)
	}

	var walk func(dir string)
	walk = func(dir string) {
		defer wg.Done()

		if opts != nil && opts.SkipDir != nil && opts.SkipDir(dir) {
			return
		}

		// Listed in bounded batches like Prepass (PS-11), with child
		// directories collected and descended only after the handle closes, so
		// open handles stay bounded by concurrency rather than by depth.
		f, err := os.Open(dir)
		if err != nil {
			errs.Add(1)
			return
		}
		entryCount := 0
		var childDirs []string
		complete := true
		for {
			entries, err := f.ReadDir(DefaultReadDirBatch)
			for _, e := range entries {
				path := dir + "/" + e.Name()
				// Excluded entries are dropped before any type dispatch, and are
				// deliberately NOT counted in entryCount: the count is the number of
				// completion signals this directory will receive, and an entry that
				// never reaches a consumer never sends one.
				if opts != nil && opts.Exclude != nil && opts.Exclude(path) {
					continue
				}
				if e.Type()&os.ModeSymlink != 0 {
					ch <- Entry{Path: path, DirPath: dir, IsSymlink: true}
					entryCount++
					continue
				}
				if e.IsDir() {
					if opts != nil && opts.OneFilesystem {
						var cst syscall.Stat_t
						if err := syscall.Stat(path, &cst); err != nil || uint64(cst.Dev) != rootDev {
							continue // out of scope, never signals: not counted
						}
					}
					entryCount++
					childDirs = append(childDirs, path)
				} else {
					ch <- Entry{Path: path, DirPath: dir, IsDir: false}
					entryCount++
				}
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				// Partway through: what was found is kept, the directory is not
				// registered, so a checkpoint never marks it complete.
				errs.Add(1)
				complete = false
				break
			}
		}
		f.Close()

		for _, path := range childDirs {
			wg.Add(1)
			select {
			case tokens <- struct{}{}:
				go func(p string) {
					walk(p)
					<-tokens
				}(path)
			default:
				walk(path)
			}
		}

		var st syscall.Stat_t
		if err := syscall.Stat(dir, &st); err == nil {
			ch <- Entry{Path: dir, DirPath: dir, IsDir: true, Mode: uint32(st.Mode) & 07777}
		} else {
			errs.Add(1)
		}

		if opts != nil && opts.RegisterDir != nil && complete {
			opts.RegisterDir(dir, entryCount)
		}
	}

	wg.Add(1)
	walk(root)
	wg.Wait()
	return nil
}

// Walk uses sequential os.ReadDir for enumeration.
func Walk(root string, ch chan<- Entry) error {
	return walkDir(root, ch)
}

func walkDir(dir string, ch chan<- Entry) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}

	for _, e := range entries {
		path := dir + "/" + e.Name()
		if e.Type()&os.ModeSymlink != 0 {
			ch <- Entry{Path: path, IsSymlink: true}
			continue
		}
		if e.IsDir() {
			walkDir(path, ch)
		} else {
			var fst syscall.Stat_t
			if err := syscall.Lstat(path, &fst); err == nil {
				ch <- Entry{Path: path, IsDir: false, Mode: uint32(fst.Mode) & 07777}
			}
		}
	}

	var st syscall.Stat_t
	if err := syscall.Stat(dir, &st); err == nil {
		ch <- Entry{Path: dir, IsDir: true, Mode: uint32(st.Mode) & 07777}
	} else {
		ch <- Entry{Path: dir, IsDir: true}
	}
	return nil
}
