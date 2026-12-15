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
// Each refusal mirrors a seam that already reports the same need lazily and
// incompletely: the local walkers return errLocalStat only once the walk is
// underway, and the exclude patterns and the evidence sink would fail (or
// worse, match nothing) without ever naming the platform as the cause.
func platformRefusals(cfg Config, restricted bool) error {
	if !restricted {
		return nil
	}
	switch {
	case cfg.Pfind:
		return fmt.Errorf("--pfind is not supported on this platform: pfind and the local walkers need a Unix client")
	case len(cfg.Handoff) > 0:
		return fmt.Errorf("partitioned runs are not supported on this platform yet: --partitions needs a Unix client")
	case len(cfg.Exclude) > 0:
		return fmt.Errorf("--exclude is not supported on this platform yet: exclude patterns use host path semantics and would not match the server's slash paths")
	case cfg.Evidence != nil:
		return fmt.Errorf("--evidence-dir is not supported on this platform yet: the evidence writer's directory flush is not implemented here")
	}
	return nil
}
