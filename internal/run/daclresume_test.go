package run

import (
	"context"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// TestResumeAcrossACLAttributeRefused: a checkpoint binds the attribute family
// its run wrote through, so neither direction of a resume across
// --nfs4-acl-attribute is accepted. Both directions go through the real
// checkpoint open (OpenResume) inside Run, over real runs against fake
// transports: one dacl-mode run whose writes go through SetDACL, one
// acl-mode run whose writes go through a SetACL stub that succeeds, so the
// checkpoint on each side is genuinely complete.
func TestResumeAcrossACLAttributeRefused(t *testing.T) {
	t.Run("acl checkpoint, dacl resume", func(t *testing.T) {
		// First run: acl attribute (the default), userspace transport whose
		// SetACL succeeds. passPreflight stands in for the audit-bypass
		// preflight, which a non-NFS filesystem would fail.
		passPreflight(t)
		root := handoffTree(t)
		specPath, s := writeSpec(t, daclSpec)
		fake := &fakeDACLTransport{supportsDACL: true}
		prev := newUserspaceTransport
		newUserspaceTransport = func(context.Context, nfs41.Config) (transport.Transport, error) {
			k, err := transport.NewKernel(root)
			if err != nil {
				return nil, err
			}
			fake.Transport = k
			return fake, nil
		}
		t.Cleanup(func() { newUserspaceTransport = prev })
		ckpt := t.TempDir() + "/ckpt"
		var out, errOut strings.Builder
		cfg := Config{
			Root: root, SpecPath: specPath, Spec: s, Transport: "userspace",
			Workers: 2, BatchSize: 1, Apply: true, Quiet: true,
			OneFilesystem: true, CheckpointPath: ckpt, ErrOut: &errOut,
		}
		if _, err := Run(context.Background(), cfg, &out); err != nil {
			t.Fatalf("first run: %v\n%s", err, errOut.String())
		}
		if setACLs, _, _, _, _, _ := fake.counts(); setACLs == 0 {
			t.Fatal("the acl-mode run wrote nothing through SetACL, so the checkpoint is not a genuine acl-mode one")
		}

		// Resume with dacl: refused before anything runs.
		cfg.ACLAttribute, cfg.Resume = "dacl", true
		errOut.Reset()
		if _, err := Run(context.Background(), cfg, &out); err == nil || !strings.Contains(errOut.String(), "run binding changed") {
			t.Fatalf("resume with dacl: err=%v stderr=%q, want a binding refusal", err, errOut.String())
		}
	})

	t.Run("dacl checkpoint, acl resume", func(t *testing.T) {
		root := handoffTree(t)
		specPath, s := writeSpec(t, daclSpec)
		fake := &fakeDACLTransport{supportsDACL: true}
		withFakeDACLTransport(t, root, fake)
		// The dacl first run proves the audit bypass before it writes; the
		// probe needs a live NFSv4 filesystem, which the fake's local kernel
		// transport is not, so the proof is stubbed like the acl side's
		// preflight above.
		spyAuditProof(t, fake)
		ckpt := t.TempDir() + "/ckpt"
		var out, errOut strings.Builder
		cfg := Config{
			Root: root, SpecPath: specPath, Spec: s, Transport: "userspace",
			Workers: 2, BatchSize: 1, Apply: true, Quiet: true,
			OneFilesystem: true, ACLAttribute: "dacl", CheckpointPath: ckpt, ErrOut: &errOut,
		}
		if _, err := Run(context.Background(), cfg, &out); err != nil {
			t.Fatalf("first run: %v\n%s", err, errOut.String())
		}
		if _, _, _, _, setDACLs, _ := fake.counts(); setDACLs == 0 {
			t.Fatal("the dacl-mode run wrote nothing through SetDACL, so the checkpoint is not a genuine dacl-mode one")
		}

		cfg.ACLAttribute, cfg.Resume = "", true
		errOut.Reset()
		if _, err := Run(context.Background(), cfg, &out); err == nil || !strings.Contains(errOut.String(), "run binding changed") {
			t.Fatalf("resume without dacl: err=%v stderr=%q, want a binding refusal", err, errOut.String())
		}
	})
}

// TestResumeLegacyCheckpointRefusedInDACLMode: a pre-binding-v2 checkpoint was
// written by an acl-attribute run -- dacl mode did not exist in that format --
// so dacl mode never offers the legacy hash to the resume open. The file is
// refused as a binding change, and nothing about it is loaded: no directory it
// recorded reaches the run's progress.
func TestResumeLegacyCheckpointRefusedInDACLMode(t *testing.T) {
	root := handoffTree(t)
	specPath, s := writeSpec(t, daclSpec)
	ckpt := writeLegacyCheckpoint(t, specPath, root, s, nil, nil)
	fake := &fakeDACLTransport{supportsDACL: true}
	withFakeDACLTransport(t, root, fake)
	var out, errOut strings.Builder
	_, err := Run(context.Background(), Config{
		Root: root, SpecPath: specPath, Spec: s, Transport: "userspace",
		Workers: 2, BatchSize: 1, Apply: true, Quiet: true,
		OneFilesystem: true, ACLAttribute: "dacl",
		CheckpointPath: ckpt, Resume: true, ErrOut: &errOut,
	}, &out)
	if err == nil {
		t.Fatal("dacl mode resumed a legacy acl-attribute checkpoint")
	}
	if !strings.Contains(errOut.String(), "run binding changed") {
		t.Errorf("refusal does not report a binding change:\n%s", errOut.String())
	}
	// The refusal names the attribute, so the operator can tell which side of
	// the attribute binding disagreed.
	if !strings.Contains(errOut.String(), "--nfs4-acl-attribute=dacl") {
		t.Errorf("refusal does not name the dacl attribute:\n%s", errOut.String())
	}
	if setACLs, _, _, _, setDACLs, _ := fake.counts(); setDACLs != 0 || setACLs != 0 {
		t.Errorf("refused resume wrote: SetDACL %d, SetACL %d", setDACLs, setACLs)
	}
}
