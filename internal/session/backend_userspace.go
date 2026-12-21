package session

import (
	"context"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// NewUserspace opens a userspace NFSv4.1 connection and returns the pieces
// build-spec and the session package both need: a speccapture.Reader, a
// speccapture.ReplayVerifier bound to the same client, and a closer that
// sends DESTROY_SESSION. This is the same construction cmd/build_spec used
// directly before the session package existed; it now lives here so both
// callers share one code path.
func NewUserspace(ctx context.Context, cfg nfs41.Config) (speccapture.Reader, speccapture.ReplayVerifier, func() error, error) {
	c, err := nfs41.New(ctx, cfg)
	if err != nil {
		return nil, nil, nil, err
	}
	return c, &speccapture.UserspaceVerifier{Client: c}, c.Close, nil
}

// userspaceBackend adapts *nfs41.Client to the session package's backend
// interface.
type userspaceBackend struct {
	client *nfs41.Client
}

var _ backend = (*userspaceBackend)(nil)

func (u *userspaceBackend) Stat(ref transport.Ref) (transport.Attr, error) {
	return u.client.Stat(ref)
}

func (u *userspaceBackend) GetACL(ref transport.Ref) ([]byte, error) {
	return u.client.GetACL(ref)
}

func (u *userspaceBackend) ResolveFresh(objectPath string) (transport.Ref, error) {
	return u.client.ResolveFresh(objectPath)
}

func (u *userspaceBackend) ServerKey() string {
	return u.client.ServerKey()
}

func (u *userspaceBackend) ProofEpoch() uint64 {
	return u.client.ProofEpoch()
}

func (u *userspaceBackend) FenceACLReads(epoch uint64) {
	u.client.FenceACLReads(epoch)
}

func (u *userspaceBackend) ClearACLFence() {
	u.client.ClearACLFence()
}

func (u *userspaceBackend) ReadDirLimited(ref transport.Ref, limit int) ([]transport.Dirent, bool, error) {
	return u.client.ReadDirLimited(ref, limit)
}

// Owner exposes the client's numeric-id read so a caller handed the backend
// can reach it by asserting transport.OwnerReader — which is how
// speccapture.CaptureWithOptions finds the exemplars' owner ids. The backend
// interface itself does not name Owner: test fakes that lack it stay valid,
// and a reader without it is a display gap, not a capture failure.
func (u *userspaceBackend) Owner(ref transport.Ref) (int64, int64, error) {
	return u.client.Owner(ref)
}

// ProbeTarget and SetACL let speccapture prove the audit bypass on a
// disposable probe before it reads the exemplars (auditproof.Prober).
func (u *userspaceBackend) ProbeTarget(ref transport.Ref) (transport.Ref, bool, func() error, error) {
	return u.client.ProbeTarget(ref)
}

func (u *userspaceBackend) SetACL(ref transport.Ref, acl []byte) error {
	return u.client.SetACL(ref, acl)
}

func (u *userspaceBackend) Verifier() speccapture.ReplayVerifier {
	return &speccapture.UserspaceVerifier{Client: u.client}
}

func (u *userspaceBackend) Close() error {
	return u.client.Close()
}
