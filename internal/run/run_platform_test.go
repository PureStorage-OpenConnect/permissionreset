package run

import (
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
