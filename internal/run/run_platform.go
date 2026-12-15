package run

import "fmt"

// platformRefusals refuses, before any transport is created or anything is
// written, the features that would misbehave at runtime on the restricted
// platform (restrictedPlatform; windows) rather than the Unix client they
// need. The Windows build of the repair engine exists so a GUI can call Run
// in-process, and it compiles and vets in CI as a cross-compile, but there is
// no native Windows run or qualification: failing closed beats a server path
// that gets Windows path semantics. It is a pure function of cfg and the
// platform constant, so the refusals are unit-testable everywhere.
//
// Partitioned runs (--partitions, Config.Handoff) are NOT refused: the
// partition state directory is locked with LockFileEx on Windows
// (internal/partition's lock_windows.go), and every server path the handoff
// and manifest carry is a slash path, matched with the same `path` semantics
// as the exclude matcher.
//
// Each refusal mirrors a seam that already reports the same need lazily and
// incompletely: the local walkers return errLocalStat only once the walk is
// underway. Exclude patterns are NOT refused: they match server paths, which
// are slash-separated on every client OS, and the matcher uses the `path`
// package (slash semantics) exclusively.
func platformRefusals(cfg Config, restricted bool) error {
	if !restricted {
		return nil
	}
	if cfg.Pfind {
		return fmt.Errorf("--pfind is not supported on this platform: pfind and the local walkers need a Unix client")
	}
	return nil
}
