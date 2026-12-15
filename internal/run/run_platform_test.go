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
		{
			name: "handoff",
			cfg:  Config{Spec: &spec.Spec{}, Handoff: []string{"part-0001"}},
			want: "partitioned runs are not supported on this platform yet",
		},
		{
			name: "exclude",
			cfg:  Config{Spec: &spec.Spec{}, Exclude: []string{"logs/*.gz"}},
			want: "--exclude is not supported on this platform yet",
		},
		{
			name: "evidence",
			cfg: func() Config {
				sink, err := evidence.Open(evidence.Options{Dir: t.TempDir() + "/ev"})
				if err != nil {
					t.Fatalf("evidence.Open: %v", err)
				}
				t.Cleanup(func() { sink.Close(false) })
				return Config{Spec: &spec.Spec{}, Evidence: sink}
			}(),
			want: "--evidence-dir is not supported on this platform yet",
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
