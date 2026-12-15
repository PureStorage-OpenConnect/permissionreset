package nfs41

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41/xdr"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs4acl"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// Compile-time assertion that the userspace client satisfies the optional
// dacl-attribute transport interface. The kernel transport does not implement
// it, which is why it is not part of transport.Transport itself.
var _ transport.DACLTransport = (*Client)(nil)

// ErrDACLNotSupported is returned when the server does not offer the NFSv4.1
// dacl attribute (RFC 8881 attribute 58), whether because FATTR4_SUPPORTED_ATTRS
// lacks the bit or because the server answered a SETATTR or GETATTR of the
// attribute with NFS4ERR_ATTRNOTSUPP. This tool never falls back to the acl
// attribute (12): an NFS ACL write through attribute 12 would lose exactly the
// inheritance and flag information the dacl attribute exists to carry, so a
// server without the capability is refused rather than served a degraded write.
var ErrDACLNotSupported = errors.New("nfs41: the server does not offer the NFSv4.1 dacl attribute (RFC 8881 attribute 58); this tool will not fall back to the acl attribute")

// daclCapability is the cached answer to SupportsDACL. nil until the first
// probe has read FATTR4_SUPPORTED_ATTRS; afterwards a pointer to whether the
// reply carried bit 58. The bitmap bytes themselves are kept so a later stage
// can test other bits without a second GETATTR.
type daclCapability struct {
	supported bool
	// raw is the complete FATTR4_SUPPORTED_ATTRS value (a bitmap4: a uint32
	// word count followed by the words), as the server returned it.
	raw []byte
}

// supportedAttrsOnce returns the server's FATTR4_SUPPORTED_ATTRS value, reading
// it once and caching it for the life of the client. Both capability questions
// -- dacl (bit 58) and acl-read (bit 12) -- are answered from these bytes, so
// the probe is shared and neither question depends on the other's verdict or
// call order: whichever method is called first pays the one GETATTR, and every
// later call on either method replays the cache.
func (c *Client) supportedAttrsOnce(ctx context.Context) ([]byte, error) {
	c.daclMu.Lock()
	defer c.daclMu.Unlock()
	if c.daclCap != nil {
		return c.daclCap.raw, nil
	}

	root, err := c.Root()
	if err != nil {
		return nil, fmt.Errorf("nfs41: probe dacl support: %w", err)
	}
	attrs, err := c.getAttributes(ctx, root, "probe dacl support", fattr4SupportedAttrs)
	if err != nil {
		return nil, fmt.Errorf("nfs41: probe dacl support: %w", err)
	}
	raw, ok := attrs[fattr4SupportedAttrs]
	if !ok {
		return nil, fmt.Errorf("nfs41: probe dacl support: server omitted FATTR4_SUPPORTED_ATTRS")
	}
	// The reading is cached even when the answer is no: the capability bit is
	// negotiated once per server, and re-asking every call would put a GETATTR
	// ahead of every ACL write on a server that will never say yes.
	c.daclCap = &daclCapability{supported: supportedAttrsHasBit(raw, fattr4DACL), raw: append([]byte(nil), raw...)}
	return c.daclCap.raw, nil
}

// SupportsDACL reports whether the server offered the NFSv4.1 dacl attribute
// (RFC 8881 attribute 58) in FATTR4_SUPPORTED_ATTRS. The answer is read once
// and cached for the life of the client; every later call replays it.
//
// A server without the bit yields (false, ErrDACLNotSupported). The
// FATTR4_ACLSUPPORT bit (13) is deliberately not consulted: it names which
// ACL types attribute 12 can carry, not whether attribute 58 exists, and a
// server can advertise aclsupport while rejecting every dacl write.
func (c *Client) SupportsDACL(ctx context.Context) (bool, error) {
	raw, err := c.supportedAttrsOnce(ctx)
	if err != nil {
		return false, err
	}
	if !supportedAttrsHasBit(raw, fattr4DACL) {
		return false, ErrDACLNotSupported
	}
	return true, nil
}

// SupportsACLRead reports whether the server's FATTR4_SUPPORTED_ATTRS offers
// the acl attribute (RFC 8881 attribute 12), the only read here that reports
// audit ACEs: the dacl attribute (58) carries none, and the sacl attribute
// (59) is not implemented. dacl mode needs this read before every write, to
// refuse an object whose ACL carries audit entries, so a server that does not
// offer attribute 12 cannot be written in that mode at all.
//
// The answer comes from the supported_attrs bytes the dacl probe already read
// and cached (a server that cannot even be probed errors here too); a second
// call costs no GETATTR. It is independent of the dacl verdict: a server
// advertising bit 12 but not bit 58 still reports (true, nil), whichever
// method is called first, and a server advertising bit 58 but not bit 12
// reports (false, nil). A missing bit 12 yields (false, nil); the caller
// words the refusal.
func (c *Client) SupportsACLRead(ctx context.Context) (bool, error) {
	raw, err := c.supportedAttrsOnce(ctx)
	if err != nil {
		return false, err
	}
	return supportedAttrsHasBit(raw, fattr4ACL), nil
}

// supportedAttrsHasBit reports whether raw -- the complete bitmap4 encoding of
// a FATTR4_SUPPORTED_ATTRS value -- carries bit. A truncated or malformed
// value reads as "not set": the caller's response to not-set here is a
// refusal, which is the safe direction for input that fails to parse.
func supportedAttrsHasBit(raw []byte, bit uint32) bool {
	if len(raw) < 4 {
		return false
	}
	words := binary.BigEndian.Uint32(raw[0:4])
	word := int(bit / 32)
	offset := 4 + 4*word
	// A bitmap4 shorter than the word the bit lives in simply does not carry
	// the bit; anything shorter than its own word count is malformed and reads
	// the same way.
	if int(words) <= word || offset+4 > len(raw) {
		return false
	}
	return binary.BigEndian.Uint32(raw[offset:offset+4])&(1<<(bit%32)) != 0
}

// GetDACL reads one complete FATTR4_DACL value and decodes it.
//
// There is no batch form and no folded-directory write in this stage: DACL
// support is probed and used one object at a time.
func (c *Client) GetDACL(ref transport.Ref) (nfs4acl.DACL, error) {
	ctx := context.Background()
	if ok, err := c.SupportsDACL(ctx); err != nil || !ok {
		if err == nil {
			err = ErrDACLNotSupported
		}
		return nfs4acl.DACL{}, err
	}

	reply, err := c.callRefFast(ctx, ref, "get DACL", func(fh []byte) []xdr.Nfs_argop4 {
		return []xdr.Nfs_argop4{OpPutFH(fh), OpGetAttr(fattr4DACL)}
	})
	if err != nil {
		if isAttrNotSuppCallError(err) {
			// Same shape as the write path's mapping: the sentinel carries the
			// caller's check, and the message keeps what the server answered.
			var se *StatusError
			errors.As(err, &se)
			return nfs4acl.DACL{}, fmt.Errorf("nfs41: get DACL %s: %w (GETATTR returned %s (%d))",
				ref.Path, ErrDACLNotSupported, xdr.Nfsstat4(se.Status), se.Status)
		}
		return nfs4acl.DACL{}, err
	}

	var raw []byte
	if reply.fast != nil {
		if len(reply.fast) != 3 || reply.fast[2].Op != uint32(xdr.OP_GETATTR) {
			return nfs4acl.DACL{}, fmt.Errorf("nfs41: get DACL %s returned an unexpected result sequence", ref.Path)
		}
		res := reply.fast[2]
		if res.Status != NFS4_OK {
			if res.Status == NFS4ERR_ATTRNOTSUPP {
				return nfs4acl.DACL{}, fmt.Errorf("nfs41: get DACL %s: %w", ref.Path, ErrDACLNotSupported)
			}
			return nfs4acl.DACL{}, fmt.Errorf("nfs41: get DACL %s: GETATTR result status %s (%d)", ref.Path,
				xdr.Nfsstat4(res.Status), res.Status)
		}
		for _, pair := range res.Attrs {
			if pair.bit == fattr4DACL {
				// The value aliases the reply buffer, which the next call on
				// this session overwrites; clone before decoding and keeping.
				raw = append([]byte(nil), pair.value...)
			}
		}
	} else {
		results := reply.gen
		if len(results) != 3 || results[2].Resop != xdr.OP_GETATTR {
			return nfs4acl.DACL{}, fmt.Errorf("nfs41: get DACL %s returned an unexpected result sequence", ref.Path)
		}
		res := results[2].Opgetattr()
		if uint32(res.Status) != NFS4_OK {
			if uint32(res.Status) == NFS4ERR_ATTRNOTSUPP {
				return nfs4acl.DACL{}, fmt.Errorf("nfs41: get DACL %s: %w", ref.Path, ErrDACLNotSupported)
			}
			return nfs4acl.DACL{}, fmt.Errorf("nfs41: get DACL %s: GETATTR result status %s (%d)", ref.Path,
				res.Status, res.Status)
		}
		attrs, err := getAttrResult(results[2])
		if err != nil {
			return nfs4acl.DACL{}, fmt.Errorf("nfs41: get DACL %s: %w", ref.Path, err)
		}
		acl, ok := attrs[fattr4DACL]
		if !ok {
			return nfs4acl.DACL{}, fmt.Errorf("nfs41: get DACL %s: server omitted FATTR4_DACL", ref.Path)
		}
		raw = acl
	}

	if raw == nil {
		return nfs4acl.DACL{}, fmt.Errorf("nfs41: get DACL %s: server omitted FATTR4_DACL", ref.Path)
	}
	d, err := nfs4acl.DecodeDACL(raw)
	if err != nil {
		return nfs4acl.DACL{}, fmt.Errorf("nfs41: get DACL %s: %w", ref.Path, err)
	}
	return d, nil
}

// SetDACL encodes and writes one complete FATTR4_DACL value with the anonymous
// stateid.
//
// The capability is checked before anything is put on the wire, so a server
// without attribute 58 sees zero SETATTR operations from this call -- there is
// no attempt, and no fallback, to write the same ACEs through attribute 12.
func (c *Client) SetDACL(ref transport.Ref, d nfs4acl.DACL) error {
	ctx := context.Background()
	if ok, err := c.SupportsDACL(ctx); err != nil || !ok {
		if err == nil {
			err = ErrDACLNotSupported
		}
		return err
	}

	encoded, err := nfs4acl.EncodeDACL(d)
	if err != nil {
		return fmt.Errorf("nfs41: set DACL %s: %w", ref.Path, err)
	}

	reply, err := c.callRefFastPinned(ctx, ref, "set DACL", func(fh []byte) []xdr.Nfs_argop4 {
		return []xdr.Nfs_argop4{OpPutFH(fh), OpSetDACL(encoded)}
	})
	if err != nil {
		if isAttrNotSuppCallError(err) {
			return setDACLStatusError(ref.Path, NFS4ERR_ATTRNOTSUPP)
		}
		return err
	}

	if reply.fast != nil {
		if len(reply.fast) != 3 || reply.fast[2].Op != uint32(xdr.OP_SETATTR) {
			return fmt.Errorf("nfs41: set DACL %s returned an unexpected result sequence", ref.Path)
		}
		res := reply.fast[2]
		if res.Status != NFS4_OK {
			return setDACLStatusError(ref.Path, res.Status)
		}
		if !slices.Contains(res.SetBits, fattr4DACL) {
			return fmt.Errorf("nfs41: set DACL %s: server did not report attribute %d as set", ref.Path, fattr4DACL)
		}
		return nil
	}
	results := reply.gen
	if len(results) != 3 || results[2].Resop != xdr.OP_SETATTR {
		return fmt.Errorf("nfs41: set DACL %s returned an unexpected result sequence", ref.Path)
	}
	res := results[2].Opsetattr()
	if uint32(res.Status) != NFS4_OK {
		return setDACLStatusError(ref.Path, uint32(res.Status))
	}
	if !attributeBitmapHas(res.Attrsset, fattr4DACL) {
		return fmt.Errorf("nfs41: set DACL %s: server did not report attribute %d as set", ref.Path, fattr4DACL)
	}
	return nil
}

// setDACLStatusError formats a failed SETATTR of FATTR4_DACL. An
// NFS4ERR_ATTRNOTSUPP is mapped onto ErrDACLNotSupported -- wrapping the
// original status with %w, so errors.Is finds the sentinel while the message
// still names what the server actually answered.
func setDACLStatusError(path string, status uint32) error {
	if status == NFS4ERR_ATTRNOTSUPP {
		return fmt.Errorf("nfs41: set DACL %s: %w (SETATTR returned %s (%d))", path,
			ErrDACLNotSupported, xdr.Nfsstat4(status), status)
	}
	return fmt.Errorf("nfs41: set DACL %s result status %s (%d)", path, xdr.Nfsstat4(status), status)
}

// isAttrNotSuppCallError reports whether err is a COMPOUND-level failure whose
// status is NFS4ERR_ATTRNOTSUPP. retryCallOn surfaces such a status as a
// *StatusError wrapping the whole call, not as a per-operation result, so the
// DACL operations check the returned error as well as the reply bodies.
func isAttrNotSuppCallError(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Status == NFS4ERR_ATTRNOTSUPP
}
