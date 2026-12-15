//go:build !unix

package walk

import (
	"errors"
)

// errLocalStat is the seam's shared refusal: the local-walker and lazy-stat
// paths below need a Unix client, because they read the object through the
// local filesystem (syscall.Stat_t and friends), which the Windows build has
// no equivalent for. The transport-based Prepass needs none of this and stays
// portable in walk.go.
var errLocalStat = errors.New("local filesystem stat is not available on this platform; --pfind and the local walkers need a Unix client")

// isDescriptorExhaustion is the !unix twin of the EMFILE/ENFILE check: nothing
// here can exhaust descriptors, so it never matches.
func isDescriptorExhaustion(err error) bool { return false }

// Stat fills in IsDir and Mode for an entry that was streamed without a stat.
// On this build the local filesystem is not readable in the way the Unix code
// needs, so a lazy stat reports the refusal. Entries streamed by a transport
// (Prepass) never set NeedStat and never reach this.
func (e *Entry) Stat() bool {
	if !e.NeedStat {
		return true
	}
	return false
}

// ParallelWalk enumerates the local filesystem with concurrent goroutines
// doing readdir. It needs the Unix stat family and is refused on this build.
func ParallelWalk(root string, ch chan<- Entry, concurrency int, errs *WalkErrors, opts *WalkOptions) error {
	return errLocalStat
}

// Walk uses sequential os.ReadDir for enumeration. It needs the Unix stat
// family and is refused on this build.
func Walk(root string, ch chan<- Entry) error {
	return errLocalStat
}
