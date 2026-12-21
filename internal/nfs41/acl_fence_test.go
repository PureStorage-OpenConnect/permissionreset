package nfs41

import (
	"errors"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41/xdr"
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
