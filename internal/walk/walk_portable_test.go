//go:build !unix

package walk

import (
	"errors"
	"testing"
)

// TestLocalWalkersRefusedOnThisBuild pins the !unix seam: the local walkers
// and the lazy stat cannot exist where the syscall.Stat_t family does not, so
// each reports the shared refusal instead of a zero-value success.
func TestLocalWalkersRefusedOnThisBuild(t *testing.T) {
	errs := &WalkErrors{}
	if err := Walk(t.TempDir(), make(chan Entry)); !errors.Is(err, errLocalStat) {
		t.Errorf("Walk() = %v, want errLocalStat", err)
	}
	if err := ParallelWalk(t.TempDir(), make(chan Entry), 2, errs, nil); !errors.Is(err, errLocalStat) {
		t.Errorf("ParallelWalk() = %v, want errLocalStat", err)
	}
	e := Entry{Path: "/any", NeedStat: true}
	if e.Stat() {
		t.Error("Entry.Stat() = true on this build, want false")
	}
}
