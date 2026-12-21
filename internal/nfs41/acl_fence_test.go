package nfs41

import (
	"errors"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/auditproof"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41/xdr"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs4acl"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

func aclFenceClient(t *testing.T) (*fakeServer, *Client, transport.Ref) {
	t.Helper()
	srv := startFakeServer(t)
	srv.AddTree(map[string][]fakeEntry{
		"/": {{Name: "f", FH: "f", ACL: []byte{0, 0, 0, 0}}},
	})
	t.Cleanup(srv.Close)
	cl := newTestClient(t, srv, Config{RetryBudget: 3})
	return srv, cl, transport.Ref{Path: "/f", FH: []byte("f")}
}

func TestRebuildFailurePreservesOriginalSessionStatus(t *testing.T) {
	srv, cl, ref := aclFenceClient(t)
	srv.InjectOnce(uint32(xdr.OP_SEQUENCE), NFS4ERR_BADSESSION)
	srv.InjectOnce(uint32(xdr.OP_CREATE_SESSION), NFS4ERR_RESOURCE)

	_, err := cl.Stat(ref)
	var original *StatusError
	if !errors.As(err, &original) || original.Status != NFS4ERR_BADSESSION {
		t.Fatalf("Stat error = %v, want wrapped original BADSESSION StatusError", err)
	}
	var rebuild *SessionCreateError
	if !errors.As(err, &rebuild) || rebuild.Status != NFS4ERR_RESOURCE {
		t.Fatalf("Stat error = %v, want wrapped CREATE_SESSION RESOURCE failure", err)
	}
}

type redialAfterFirstACLProber struct {
	*Client
	srv               *fakeServer
	dropped           bool
	getAttrsAfterDrop int
	setAttrsAfterDrop int
	removesAfterDrop  int
}

func (p *redialAfterFirstACLProber) ProbeTarget(dir transport.Ref) (transport.Ref, bool, func() error, error) {
	target, isDir, cleanup, err := p.Client.ProbeTarget(dir)
	if err != nil {
		return transport.Ref{}, false, nil, err
	}
	acl, err := nfs4acl.ParseACLSpec([]string{"A::OWNER@:r"})
	if err != nil {
		return transport.Ref{}, false, nil, err
	}
	if err := p.Client.SetACL(target, acl); err != nil {
		return transport.Ref{}, false, nil, err
	}
	return target, isDir, cleanup, nil
}

func (p *redialAfterFirstACLProber) GetACL(ref transport.Ref) ([]byte, error) {
	acl, err := p.Client.GetACL(ref)
	if err == nil && !p.dropped {
		p.dropped = true
		p.srv.DropConnection()
		p.getAttrsAfterDrop = p.srv.CallCount(uint32(xdr.OP_GETATTR))
		p.setAttrsAfterDrop = p.srv.CallCount(uint32(xdr.OP_SETATTR))
		p.removesAfterDrop = p.srv.CallCount(opREMOVE)
	}
	return acl, err
}

func TestProbeFenceStopsWholeTransactionAfterRedial(t *testing.T) {
	srv := startFakeServer(t, withMaxFileSize(1<<46))
	defer srv.Close()
	var warnings []string
	cl := newTestClient(t, srv, Config{
		Connections: 1, Export: "/", RetryBudget: 3,
		ProbeWarnings: func(msg string) { warnings = append(warnings, msg) },
	})
	prober := &redialAfterFirstACLProber{Client: cl, srv: srv}
	epoch := cl.ProofEpoch()
	cl.FenceACLReads(epoch)
	defer cl.ClearACLFence()

	proof, err := auditproof.Prove(prober, transport.Ref{})
	if !errors.Is(err, ErrSessionReplaced) {
		t.Fatalf("proof = %+v, error = %v; want ErrSessionReplaced", proof, err)
	}
	if proof.Probe != "" {
		t.Fatalf("proof succeeded after a redial: %+v", proof)
	}
	if !prober.dropped || cl.ProofEpoch() == epoch {
		t.Fatal("test did not force a successful redial after the probe's first ACL read")
	}
	if len(warnings) == 0 || !strings.Contains(warnings[len(warnings)-1], "may have been left behind") {
		t.Fatalf("ProbeWarnings = %v, want refused cleanup to report a possible leftover", warnings)
	}
	for _, tc := range []struct {
		name  string
		op    uint32
		after int
	}{
		{name: "GETATTR", op: uint32(xdr.OP_GETATTR), after: prober.getAttrsAfterDrop},
		{name: "SETATTR", op: uint32(xdr.OP_SETATTR), after: prober.setAttrsAfterDrop},
		{name: "REMOVE", op: opREMOVE, after: prober.removesAfterDrop},
	} {
		if got := srv.CallCount(tc.op); got != tc.after {
			t.Errorf("%s calls after redial = %d, before completion = %d; replacement session received a fenced probe request", tc.name, got, tc.after)
		}
	}
}

func assertProbeFenceRefusesRetry(t *testing.T, operation uint32, run func(*Client, transport.Ref, transport.Ref) error) {
	t.Helper()
	srv, cl, ref := aclFenceClient(t)
	root, err := cl.Root()
	if err != nil {
		t.Fatalf("Root: %v", err)
	}
	epoch := cl.ProofEpoch()
	sessions := srv.SessionCount()
	callsBefore := srv.CallCount(operation)
	cl.FenceACLReads(epoch)
	defer cl.ClearACLFence()

	// Fail the first SEQUENCE before the requested operation executes, then let
	// the session rebuild succeed. The fence must stop the next attempt.
	srv.InjectOnce(uint32(xdr.OP_SEQUENCE), NFS4ERR_BADSESSION)
	if err := run(cl, root, ref); !errors.Is(err, ErrSessionReplaced) {
		t.Fatalf("fenced operation error = %v, want ErrSessionReplaced", err)
	}
	if cl.ProofEpoch() == epoch || srv.SessionCount() <= sessions {
		t.Fatal("test did not create a replacement session")
	}
	if got := srv.CallCount(operation); got != callsBefore {
		t.Fatalf("operation %d calls = %d, want %d: retry reached the replacement session", operation, got, callsBefore)
	}
}

func TestStatFenceRefusesRetryAfterSessionRebuild(t *testing.T) {
	assertProbeFenceRefusesRetry(t, uint32(xdr.OP_GETATTR), func(cl *Client, _ transport.Ref, ref transport.Ref) error {
		_, err := cl.Stat(ref)
		return err
	})
}

func TestResolveFreshFenceRefusesRetryAfterSessionRebuild(t *testing.T) {
	assertProbeFenceRefusesRetry(t, uint32(xdr.OP_LOOKUP), func(cl *Client, _ transport.Ref, ref transport.Ref) error {
		_, err := cl.ResolveFresh(ref.Path)
		return err
	})
}

func TestProbeFenceCreateRefusesRetryAfterSessionRebuild(t *testing.T) {
	assertProbeFenceRefusesRetry(t, uint32(xdr.OP_CREATE), func(cl *Client, root transport.Ref, _ transport.Ref) error {
		_, err := cl.Mkdir(root, "probe", nil, 0o750)
		return err
	})
}

func TestProbeFenceSetAttrRefusesRetryAfterSessionRebuild(t *testing.T) {
	assertProbeFenceRefusesRetry(t, uint32(xdr.OP_SETATTR), func(cl *Client, _ transport.Ref, ref transport.Ref) error {
		return cl.SetACL(ref, []byte{0, 0, 0, 0})
	})
}

func TestProbeFenceGetAttrRefusesRetryAfterSessionRebuild(t *testing.T) {
	assertProbeFenceRefusesRetry(t, uint32(xdr.OP_GETATTR), func(cl *Client, _ transport.Ref, ref transport.Ref) error {
		_, err := cl.GetACL(ref)
		return err
	})
}

func TestProbeFenceRemoveRefusesRetryAfterSessionRebuild(t *testing.T) {
	assertProbeFenceRefusesRetry(t, opREMOVE, func(cl *Client, root transport.Ref, _ transport.Ref) error {
		return cl.Remove(root, "f")
	})
}

func TestACLFenceRefusesRetryAfterSessionRebuild(t *testing.T) {
	srv, cl, ref := aclFenceClient(t)
	epoch := cl.ProofEpoch()
	sessions := srv.SessionCount()
	aclReads := srv.CallCount(uint32(xdr.OP_GETATTR))
	cl.FenceACLReads(epoch)
	defer cl.ClearACLFence()

	// The first ACL compound dies at SEQUENCE, before GETATTR can execute. The
	// client rebuilds its session, but the retry must not read on that session.
	srv.InjectOnce(uint32(xdr.OP_SEQUENCE), NFS4ERR_BADSESSION)
	_, err := cl.GetACL(ref)
	if !errors.Is(err, ErrSessionReplaced) {
		t.Fatalf("GetACL error = %v, want ErrSessionReplaced", err)
	}
	if cl.ProofEpoch() == epoch {
		t.Fatal("ProofEpoch did not advance after the successful session rebuild")
	}
	if srv.SessionCount() <= sessions {
		t.Fatal("fake server did not create a replacement session")
	}
	if got := srv.CallCount(uint32(xdr.OP_GETATTR)); got != aclReads {
		t.Fatalf("GETATTR calls = %d, want %d: replacement session received an ACL read", got, aclReads)
	}
}

func TestACLFenceEpochMismatchSendsNothing(t *testing.T) {
	for _, tc := range []struct {
		name string
		read func(*Client, transport.Ref) error
	}{
		{name: "single", read: func(cl *Client, ref transport.Ref) error {
			_, err := cl.GetACL(ref)
			return err
		}},
		{name: "batch", read: func(cl *Client, ref transport.Ref) error {
			_, err := cl.GetACLBatch([]transport.Ref{ref})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, cl, ref := aclFenceClient(t)
			epoch := cl.ProofEpoch()

			// An ordinary metadata read rebuilds successfully and advances the
			// epoch, as happens between a completed proof and a later ACL read.
			srv.InjectOnce(uint32(xdr.OP_SEQUENCE), NFS4ERR_BADSESSION)
			if _, err := cl.Stat(ref); err != nil {
				t.Fatalf("Stat after forced rebuild: %v", err)
			}
			if cl.ProofEpoch() == epoch {
				t.Fatal("ProofEpoch did not advance")
			}
			aclReads := srv.CallCount(uint32(xdr.OP_GETATTR))
			sequences := srv.CallCount(uint32(xdr.OP_SEQUENCE))
			cl.FenceACLReads(epoch)
			defer cl.ClearACLFence()

			// Omit FH too: the refusal must precede even filehandle resolution.
			if err := tc.read(cl, transport.Ref{Path: ref.Path}); !errors.Is(err, ErrSessionReplaced) {
				t.Fatalf("ACL read error = %v, want ErrSessionReplaced", err)
			}
			if got := srv.CallCount(uint32(xdr.OP_GETATTR)); got != aclReads {
				t.Fatalf("GETATTR calls = %d, want %d", got, aclReads)
			}
			if got := srv.CallCount(uint32(xdr.OP_SEQUENCE)); got != sequences {
				t.Fatalf("SEQUENCE calls = %d, want %d: refused read reached the wire", got, sequences)
			}
		})
	}
}
