package main

import (
	"context"
	"flag"
	"io"
	"testing"
)

// TestSweepStaysLegacyACLAttribute: sweep tunes the acl attribute (attribute
// 12) only. It offers no --nfs4-acl-attribute flag, and the base config it
// hands every trial runner leaves run.Config.ACLAttribute at its default, so a
// sweep can never drift into dacl mode and write a trial result that measures
// a different attribute family than the one permissionreset runs by default.
func TestSweepStaysLegacyACLAttribute(t *testing.T) {
	fs, _ := registerSweepFlags(flag.NewFlagSet("sweep", flag.ContinueOnError), io.Discard)
	if f := fs.Lookup("nfs4-acl-attribute"); f != nil {
		t.Errorf("sweep registers --%s; the sweep tunes the acl attribute only", f.Name)
	}

	deps, baseline, trials := configuredFixture(t, []float64{100, 180, 180, 180, 100})
	if code := execute(context.Background(), validArgs(t), deps, io.Discard, io.Discard); code != 0 {
		t.Fatalf("execute: exit %d", code)
	}
	for _, r := range []*scriptedRunner{baseline, trials} {
		if !r.configured {
			t.Fatalf("%s runner was never built with a config", r.name)
		}
		if r.cfg.ACLAttribute != "" {
			t.Errorf("%s runner config sets ACLAttribute %q, want the default", r.name, r.cfg.ACLAttribute)
		}
	}
}
