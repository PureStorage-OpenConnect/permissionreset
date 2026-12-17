package nfs41

import (
	"context"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// WithContext returns a lightweight view of the client whose every operation
// runs under ctx: each RPC, each retry-backoff sleep, each page of a READDIR
// cookie chain and every slot/wait on the session is aborted when ctx is
// cancelled. This is how run.Run makes a cancelled Scan really stop rather
// than merely notice the cancellation at its own loop boundaries.
//
// The view shares the client's state — the connection pool, the filehandle
// cache, the closed flag — and takes no ownership of it: View.Close closes the
// underlying client (so a run may close what it built through the view it was
// given), and nothing about WithContext itself opens or closes anything. The
// original client and any number of views may be used concurrently.
//
// A nil ctx is treated as context.Background() by the operations themselves;
// binding a context that is already done yields a view whose every call fails
// with the context's error without issuing an RPC.
func (c *Client) WithContext(ctx context.Context) transport.Transport {
	return &boundClient{c: c, ctx: ctx}
}

// boundClient is the view WithContext returns. It implements every transport
// interface the concrete client does — Transport, transport.OwnerReader, plus
// Platform/ServerIdentity/WriteStats so run.Run's structural assertions keep
// answering through the binding — by delegating to the client's context-aware
// internals with the stored ctx.
type boundClient struct {
	c   *Client
	ctx context.Context
}

var (
	_ transport.Transport     = (*boundClient)(nil)
	_ transport.OwnerReader   = (*boundClient)(nil)
	_ transport.ContextBinder = (*boundClient)(nil)
	_ transport.ContextBinder = (*Client)(nil)
)

func (b *boundClient) Root() (transport.Ref, error) { return b.c.Root() }

func (b *boundClient) ReadDir(ref transport.Ref) ([]transport.Dirent, error) {
	out, _, _, err := b.c.readDirInternal(b.ctx, ref, nil, 0)
	return out, err
}

func (b *boundClient) ReadDirLimited(ref transport.Ref, limit int) ([]transport.Dirent, bool, error) {
	out, _, truncated, err := b.c.readDirInternal(b.ctx, ref, nil, limit)
	return out, truncated, err
}

func (b *boundClient) ReadDirSetACL(ref transport.Ref, acl []byte) ([]transport.Dirent, bool, error) {
	out, aclApplied, _, err := b.c.readDirInternal(b.ctx, ref, acl, 0)
	return out, aclApplied, err
}

func (b *boundClient) Stat(ref transport.Ref) (transport.Attr, error) {
	return b.c.stat(b.ctx, ref)
}

func (b *boundClient) Owner(ref transport.Ref) (int64, int64, error) {
	return b.c.owner(b.ctx, ref)
}

func (b *boundClient) SetACL(ref transport.Ref, acl []byte) error {
	return b.c.setACL(b.ctx, ref, acl)
}

func (b *boundClient) GetACL(ref transport.Ref) ([]byte, error) {
	return b.c.getACL(b.ctx, ref)
}

func (b *boundClient) GetACLBatch(refs []transport.Ref) ([][]byte, error) {
	return b.c.getACLBatch(b.ctx, refs)
}

func (b *boundClient) Chmod(ref transport.Ref, mode uint32) error {
	return b.c.chmod(b.ctx, ref, mode)
}

func (b *boundClient) Chown(ref transport.Ref, uid, gid int) error {
	return b.c.chown(b.ctx, ref, uid, gid)
}

func (b *boundClient) ProbeTarget(ref transport.Ref) (transport.Ref, bool, func() error, error) {
	return b.c.probeTarget(b.ctx, ref)
}

// Close closes the underlying client: the view holds no resources of its own,
// and a run that built the transport wants `defer tr.Close()` on the bound
// view to mean exactly what it means on the client — with one difference that
// belongs to the binding: when this view's context is already cancelled, the
// close is unwinding a cancelled run inside its caller's drain deadline, so it
// gives the pool's DESTROY_SESSION handshakes cancelCloseTimeout in TOTAL (one
// shared deadline, not one per session) and closes whatever remains hard
// rather than waiting out the full RPC timeout on a server that may have gone
// silent. A close through a live view is exactly Client.Close.
func (b *boundClient) Close() error {
	if b.ctx != nil && b.ctx.Err() != nil {
		return b.c.closeWithin(cancelCloseTimeout)
	}
	return b.c.Close()
}

// WithContext rebinds the same client to a different context; the previous
// view remains usable under its own context.
func (b *boundClient) WithContext(ctx context.Context) transport.Transport {
	return &boundClient{c: b.c, ctx: ctx}
}

// Platform and ServerIdentity are identity queries with no RPC of their own
// (both read state negotiated at construction), so the bound ctx cannot
// change their answer and they delegate plainly.
func (b *boundClient) Platform() Platform              { return b.c.Platform() }
func (b *boundClient) ServerIdentity() *ServerIdentity { return b.c.ServerIdentity() }

func (b *boundClient) WriteStats() (batches, records uint64) { return b.c.WriteStats() }
