//go:build unix

package walk

import (
	"path/filepath"
	"syscall"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// kernelTransport returns a kernel transport over a tmpdir tree, which is what
// every Prepass test that predates the transport seam needs in order to keep
// exercising the syscall path it was written against.
func kernelTransport(t *testing.T, root string) transport.Transport {
	t.Helper()
	k, err := transport.NewKernel(root)
	if err != nil {
		t.Fatalf("NewKernel(%q): %v", root, err)
	}
	t.Cleanup(func() { k.Close() })
	return k
}

func TestParallelWalkSpecialFileFIFO(t *testing.T) {
	root := t.TempDir()
	fifo := filepath.Join(root, "pipe")
	if err := syscall.Mkfifo(fifo, 0644); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	ch := make(chan Entry, 100)
	errs := &WalkErrors{}
	go func() {
		ParallelWalk(root, ch, 4, errs, nil)
		close(ch)
	}()

	var found bool
	for e := range ch {
		if filepath.Base(e.Path) == "pipe" {
			found = true
			if e.IsDir {
				t.Error("FIFO classified as directory")
			}
			if e.IsSymlink {
				t.Error("FIFO classified as symlink")
			}
		}
	}
	if !found {
		t.Error("FIFO was not enumerated")
	}
	if errs.Count() != 0 {
		t.Errorf("walk errors = %d, want 0", errs.Count())
	}
}
