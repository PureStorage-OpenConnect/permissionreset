package run

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/evidence"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
)

// platformTestConfig is a clean config: every field platformRefusals can
// refuse is at its zero value.
func platformTestConfig() Config {
	return Config{Spec: &spec.Spec{}}
}

func TestPlatformRefusalsCleanConfigPasses(t *testing.T) {
	if err := platformRefusals(platformTestConfig(), true); err != nil {
		t.Fatalf("platformRefusals(restricted, clean config) = %v, want nil", err)
	}
	if err := platformRefusals(platformTestConfig(), false); err != nil {
		t.Fatalf("platformRefusals(unrestricted, clean config) = %v, want nil", err)
	}
}

// Exclude patterns are not refused on the restricted platform: they match
// server paths, which are slash-separated on every client OS, and the matcher
// (internal/spec) uses the `path` package exclusively, so a pattern means the
// same thing there as on a Unix client.
func TestPlatformRefusalsRestrictedAllowsExclude(t *testing.T) {
	cfg := platformTestConfig()
	cfg.Exclude = []string{"logs/*.gz", ".snapshot"}
	if err := platformRefusals(cfg, true); err != nil {
		t.Fatalf("platformRefusals(restricted, exclude set) = %v, want nil (slash-path excludes work on every platform)", err)
	}
}

// Evidence output is not refused on the restricted platform: the evidence
// writer's directory flush is implemented there (internal/fsync opens the
// directory with write access on Windows, so FlushFileBuffers succeeds).
func TestPlatformRefusalsRestrictedAllowsEvidence(t *testing.T) {
	sink, err := evidence.Open(evidence.Options{Dir: t.TempDir() + "/ev"})
	if err != nil {
		t.Fatalf("evidence.Open: %v", err)
	}
	t.Cleanup(func() { sink.Close(false) })
	cfg := platformTestConfig()
	cfg.Evidence = sink
	if err := platformRefusals(cfg, true); err != nil {
		t.Fatalf("platformRefusals(restricted, evidence set) = %v, want nil", err)
	}
}

func TestPlatformRefusalsRestricted(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want string
	}{
		{
			name: "pfind",
			cfg:  Config{Spec: &spec.Spec{}, Pfind: true},
			want: "--pfind is not supported on this platform",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := platformRefusals(tt.cfg, true)
			if err == nil {
				t.Fatalf("platformRefusals(restricted, %s) = nil, want refusal naming %q", tt.name, tt.want)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("refusal %q does not name %q", err, tt.want)
			}
		})
	}
}

// Partitioned runs are not refused on the restricted platform: the partition
// state directory is locked with LockFileEx there (internal/partition's
// lock_windows.go), and the handoff and manifest paths are slash paths matched
// with `path` semantics, exactly like the exclude patterns above.
func TestPlatformRefusalsRestrictedAllowsHandoff(t *testing.T) {
	cfg := platformTestConfig()
	cfg.Handoff = []string{"/export/data/part-0001"}
	if err := platformRefusals(cfg, true); err != nil {
		t.Fatalf("platformRefusals(restricted, handoff set) = %v, want nil (partitioned runs work on every platform)", err)
	}
}

func sameErrorText(t *testing.T, got, want error) {
	t.Helper()
	if (got == nil) != (want == nil) {
		t.Errorf("error nil-ness mismatch: got %v, want %v", got, want)
		return
	}
	if got != nil && got.Error() != want.Error() {
		t.Errorf("error text mismatch: got %q, want %q", got.Error(), want.Error())
	}
}

// TestPlatformRefusalsExportedMatchesPredicate pins that the exported
// pre-check is the same predicate Run applies, evaluated against this build's
// restrictedPlatform. The refusal triggers themselves are enumerated by
// TestPlatformRefusalsRestricted (refused) and the Allows* tests (not
// refused): if platformRefusals grows a trigger, the command's pre-check
// (cmd/permissionreset validateTransport) must carry the field, and those
// tests are where the new trigger shows up.
func TestPlatformRefusalsExportedMatchesPredicate(t *testing.T) {
	clean := platformTestConfig()
	sameErrorText(t, PlatformRefusals(clean), platformRefusals(clean, restrictedPlatform))
	pfind := platformTestConfig()
	pfind.Pfind = true
	sameErrorText(t, PlatformRefusals(pfind), platformRefusals(pfind, restrictedPlatform))
	if restrictedPlatform && PlatformRefusals(pfind) == nil {
		t.Error("on the restricted platform the exported check must refuse --pfind")
	}
	if !restrictedPlatform && PlatformRefusals(pfind) != nil {
		t.Error("on an unrestricted platform the exported check must pass --pfind")
	}
}

// TestRunClosesSinkWhenPlatformRefused: the refusal at the top of Run happens
// before Run registers its evidence-close defer, so a caller that handed Run
// an open sink must not get a half-open one back. The seam stands in for the
// restricted platform, which a Linux (or darwin) test build cannot otherwise
// reach.
func TestRunClosesSinkWhenPlatformRefused(t *testing.T) {
	orig := platformRefusalsForRun
	platformRefusalsForRun = func(Config, bool) error {
		return errors.New("test platform refusal")
	}
	t.Cleanup(func() { platformRefusalsForRun = orig })

	evDir := t.TempDir() + "/ev"
	sink, err := evidence.Open(evidence.Options{Dir: evDir})
	if err != nil {
		t.Fatalf("evidence.Open: %v", err)
	}
	_, runErr := Run(context.Background(), Config{
		Spec:     &spec.Spec{},
		Evidence: sink,
		ErrOut:   io.Discard,
	}, io.Discard)
	if runErr == nil {
		t.Fatal("Run with a refusing platform predicate should fail")
	}
	if _, err := os.Stat(filepath.Join(evDir, evidence.ManifestName)); err != nil {
		t.Errorf("the refused run must close the sink and write its manifest: %v", err)
	}
}

func TestPlatformRefusalsUnrestrictedAllowsAll(t *testing.T) {
	sink, err := evidence.Open(evidence.Options{Dir: t.TempDir() + "/ev"})
	if err != nil {
		t.Fatalf("evidence.Open: %v", err)
	}
	t.Cleanup(func() { sink.Close(false) })
	cfg := Config{
		Spec:     &spec.Spec{},
		Pfind:    true,
		Handoff:  []string{"part-0001"},
		Exclude:  []string{"logs/*.gz"},
		Evidence: sink,
	}
	if err := platformRefusals(cfg, false); err != nil {
		t.Fatalf("platformRefusals(unrestricted, all triggers set) = %v, want nil", err)
	}
}
