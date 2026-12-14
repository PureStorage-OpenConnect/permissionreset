package nfs41

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41/xdr"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs4acl"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// daclTestTree is the tree the DACL tests run against: one export directory
// with one file whose DACL the tests seed and read back.
func daclTestTree() map[string][]fakeEntry {
	return map[string][]fakeEntry{
		"/":   {{Name: "fs", FH: "fs", IsDir: true}},
		"/fs": {{Name: "a", FH: "a"}},
	}
}

// daclTestDACL is the DACL the tests write and read back. Two ordered ACEs
// with an INHERITED_ACE flag on the second, so order and flag comparisons both
// have something to catch.
func daclTestDACL() nfs4acl.DACL {
	return nfs4acl.DACL{
		Flags: nfs4acl.ACL4FlagAutoInherit | nfs4acl.ACL4FlagProtected,
		ACEs: []nfs4acl.ACE{
			{Type: nfs4acl.TypeAllow, Mask: nfs4acl.MaskReadData | nfs4acl.MaskExecute, Who: "OWNER@"},
			{Type: nfs4acl.TypeDeny, Flags: nfs4acl.FlagInherited, Mask: nfs4acl.MaskWriteData, Who: "jdoe@example.com"},
		},
	}
}

// TestSupportsDACLReadsSupportedAttrs checks the capability question is
// answered from FATTR4_SUPPORTED_ATTRS bit 58: set means yes, missing means
// no, and the no carries ErrDACLNotSupported so the caller's message names the
// dacl attribute rather than "not supported" in general.
func TestSupportsDACLReadsSupportedAttrs(t *testing.T) {
	t.Run("bit set", func(t *testing.T) {
		srv := startFakeServer(t)
		srv.AddTree(daclTestTree())
		cl := newTestClient(t, srv, Config{Connections: 1, Export: "/fs"})

		ok, err := cl.SupportsDACL(context.Background())
		if err != nil {
			t.Fatalf("SupportsDACL: %v", err)
		}
		if !ok {
			t.Fatal("SupportsDACL = false, want true for a fake advertising bit 58")
		}
	})

	t.Run("bit missing", func(t *testing.T) {
		srv := startFakeServer(t, withDACLDisabled())
		srv.AddTree(daclTestTree())
		cl := newTestClient(t, srv, Config{Connections: 1, Export: "/fs"})

		ok, err := cl.SupportsDACL(context.Background())
		if ok {
			t.Fatal("SupportsDACL = true, want false for a fake without bit 58")
		}
		if !errors.Is(err, ErrDACLNotSupported) {
			t.Fatalf("SupportsDACL error = %v, want ErrDACLNotSupported", err)
		}
	})

	t.Run("cached", func(t *testing.T) {
		srv := startFakeServer(t)
		srv.AddTree(daclTestTree())
		cl := newTestClient(t, srv, Config{Connections: 1, Export: "/fs"})
		ctx := context.Background()

		if _, err := cl.SupportsDACL(ctx); err != nil {
			t.Fatalf("first SupportsDACL: %v", err)
		}
		before := srv.CallCount(uint32(xdr.OP_GETATTR))
		if _, err := cl.SupportsDACL(ctx); err != nil {
			t.Fatalf("second SupportsDACL: %v", err)
		}
		if got := srv.CallCount(uint32(xdr.OP_GETATTR)) - before; got != 0 {
			t.Fatalf("cached SupportsDACL sent %d more GETATTRs, want 0", got)
		}
	})
}

// TestSetDACLRefusedWithoutCapabilityBit pins the refusal: on a server
// without bit 58, SetDACL fails with ErrDACLNotSupported and puts zero
// SETATTR operations on the wire. Any SETATTR at all would be the fallback
// this stage exists to rule out.
func TestSetDACLRefusedWithoutCapabilityBit(t *testing.T) {
	srv := startFakeServer(t, withDACLDisabled())
	srv.AddTree(daclTestTree())
	cl := newTestClient(t, srv, Config{Connections: 1, Export: "/fs"})

	err := cl.SetDACL(transport.Ref{Path: "/fs/a", FH: []byte("a")}, daclTestDACL())
	if !errors.Is(err, ErrDACLNotSupported) {
		t.Fatalf("SetDACL error = %v, want ErrDACLNotSupported", err)
	}
	if got := srv.CallCount(uint32(xdr.OP_SETATTR)); got != 0 {
		t.Fatalf("refused SetDACL sent %d SETATTR operations, want 0", got)
	}
	if srv.ACLFor("a") != nil {
		t.Error("refused SetDACL stored an attribute-12 ACL on the fake")
	}
}

// TestSetDACLAttrNotSuppMapsToErrDACLNotSupported checks the server-side
// answer maps onto the same exported error: a server may advertise bit 58 and
// still answer the write with NFS4ERR_ATTRNOTSUPP, and the caller must see
// ErrDACLNotSupported (with the original status wrapped in) either way.
func TestSetDACLAttrNotSuppMapsToErrDACLNotSupported(t *testing.T) {
	srv := startFakeServer(t)
	srv.AddTree(daclTestTree())
	srv.InjectOnce(uint32(xdr.OP_SETATTR), errAttrNotSupp)
	cl := newTestClient(t, srv, Config{Connections: 1, Export: "/fs"})

	err := cl.SetDACL(transport.Ref{Path: "/fs/a", FH: []byte("a")}, daclTestDACL())
	if !errors.Is(err, ErrDACLNotSupported) {
		t.Fatalf("SetDACL error = %v, want ErrDACLNotSupported", err)
	}
	// The original status stays visible in the message, so an operator reading
	// a log sees what the server actually said rather than only the mapping.
	if !bytes.Contains([]byte(err.Error()), []byte("NFS4ERR_ATTRNOTSUPP")) {
		t.Errorf("error does not name the original status: %v", err)
	}
}

// TestGetDACLRoundTrip writes a DACL through SetDACL, reads it back through
// GetDACL, and requires the flags word and the ordered ACEs to survive.
func TestGetDACLRoundTrip(t *testing.T) {
	srv := startFakeServer(t)
	srv.AddTree(daclTestTree())
	cl := newTestClient(t, srv, Config{Connections: 1, Export: "/fs"})
	ref := transport.Ref{Path: "/fs/a", FH: []byte("a")}

	if err := cl.SetDACL(ref, daclTestDACL()); err != nil {
		t.Fatalf("SetDACL: %v", err)
	}
	stored := srv.DACLFor("a")
	if stored == nil {
		t.Fatal("SetDACL wrote nothing the fake recorded")
	}
	wantHex := "00000003" + "00000002" +
		"00000000" + "00000000" + "00000021" + "00000006" + "4f574e4552400000" +
		"00000001" + "00000080" + "00000002" + "00000010" + "6a646f65406578616d706c652e636f6d"
	if gotHex := hex.EncodeToString(stored); gotHex != wantHex {
		t.Fatalf("fake stored:\n got %s\nwant %s", gotHex, wantHex)
	}

	got, err := cl.GetDACL(ref)
	if err != nil {
		t.Fatalf("GetDACL: %v", err)
	}
	if !nfs4acl.DACLEqual(got, daclTestDACL(), nil) {
		t.Fatalf("GetDACL round trip:\n got %+v\nwant %+v", got, daclTestDACL())
	}
}

// TestFastDecodeSkipsDACLAttribute proves the fast decoder handles attribute
// 58 rather than declining: a GETATTR reply carrying the DACL followed by a
// later attribute decodes to both values on the fast path, byte-identical to
// what the generated decoder produces. An attribute of unknown width stops the
// fast decoder from locating anything after it, so this is the parity the
// client depends on once a server sends more than attr 58 alone.
func TestFastDecodeSkipsDACLAttribute(t *testing.T) {
	dacl, err := nfs4acl.EncodeDACL(daclTestDACL())
	if err != nil {
		t.Fatalf("EncodeDACL: %v", err)
	}
	mode := []byte{0, 0, 0x01, 0xED} // 0o755, big-endian
	bitmap, values := EncodeAttrList([]uint32{fattr4Mode, fattr4DACL}, [][]byte{mode, dacl})
	attrs := xdr.Fattr4{Attrmask: bitmap, Attr_vals: values}

	res := xdr.Nfs_resop4{Resop: xdr.OP_GETATTR}
	res.Opgetattr().Status = xdr.NFS4_OK
	*res.Opgetattr().Resok4() = xdr.GETATTR4resok{Obj_attributes: attrs}
	reply := xdr.COMPOUND4res{Status: xdr.NFS4_OK, Resarray: []xdr.Nfs_resop4{res}}
	var buf bytes.Buffer
	reply.XdrMarshal(xdr.XdrOut{Out: &buf}, "")
	raw := buf.Bytes()

	status, results, ok, err := decodeCompoundFast(raw)
	if err != nil || !ok {
		t.Fatalf("the fast decoder declined a GETATTR carrying attr 58 (ok=%v, err=%v); "+
			"it falls back instead of decoding", ok, err)
	}
	if status != NFS4_OK || len(results) != 1 || results[0].Op != uint32(xdr.OP_GETATTR) {
		t.Fatalf("decoded status %d, %d results", status, len(results))
	}
	var gotMode, gotDACL []byte
	for _, pair := range results[0].Attrs {
		switch pair.bit {
		case fattr4Mode:
			gotMode = append([]byte(nil), pair.value...)
		case fattr4DACL:
			gotDACL = append([]byte(nil), pair.value...)
		}
	}
	if !bytes.Equal(gotMode, mode) {
		t.Errorf("fast decode mode: got %x, want %x", gotMode, mode)
	}
	if !bytes.Equal(gotDACL, dacl) {
		t.Errorf("fast decode DACL: got %x, want %x", gotDACL, dacl)
	}

	// Generated-path parity: the reference decoder reads the same two values
	// out of the same reply.
	fastDecodeEnabled = false
	defer func() { fastDecodeEnabled = true }()
	parsedStatus, parsed, err := ParseCompound(raw)
	if err != nil {
		t.Fatalf("ParseCompound: %v", err)
	}
	if parsedStatus != NFS4_OK || len(parsed) != 1 {
		t.Fatalf("generated decode: status %d, %d results", parsedStatus, len(parsed))
	}
	genAttrs, err := getAttrResult(parsed[0])
	if err != nil {
		t.Fatalf("getAttrResult: %v", err)
	}
	if !bytes.Equal(genAttrs[fattr4Mode], mode) || !bytes.Equal(genAttrs[fattr4DACL], dacl) {
		t.Errorf("generated decode disagrees with the fast decoder:\n mode %x / %x\n dacl %x / %x",
			genAttrs[fattr4Mode], mode, genAttrs[fattr4DACL], dacl)
	}
}

// TestNoFallbackToACLAttribute pins the headline rule end to end: after a
// SetDACL fails because the server lacks the dacl attribute, nothing about the
// attribute-12 path has been touched -- no SETATTR, no attr-12 GETATTR, no
// stored ACL. The dacl attribute is opt-in precisely because an acl write
// would lose the flags word; a silent fallback would ship that loss.
func TestNoFallbackToACLAttribute(t *testing.T) {
	srv := startFakeServer(t, withDACLDisabled())
	srv.AddTree(daclTestTree())
	cl := newTestClient(t, srv, Config{Connections: 1, Export: "/fs"})
	ctx := context.Background()

	// The capability probe is the only GETATTR this exchange is allowed: read
	// its cost first so the assertion measures the failure, not the setup.
	if _, err := cl.SupportsDACL(ctx); !errors.Is(err, ErrDACLNotSupported) {
		t.Fatalf("SupportsDACL: %v, want ErrDACLNotSupported", err)
	}
	getAttrBaseline := srv.CallCount(uint32(xdr.OP_GETATTR))
	setAttrBaseline := srv.CallCount(uint32(xdr.OP_SETATTR))

	err := cl.SetDACL(transport.Ref{Path: "/fs/a", FH: []byte("a")}, daclTestDACL())
	if !errors.Is(err, ErrDACLNotSupported) {
		t.Fatalf("SetDACL error = %v, want ErrDACLNotSupported", err)
	}
	if got := srv.CallCount(uint32(xdr.OP_SETATTR)) - setAttrBaseline; got != 0 {
		t.Errorf("SetDACL sent %d SETATTRs after the capability refusal, want 0", got)
	}
	if got := srv.CallCount(uint32(xdr.OP_GETATTR)) - getAttrBaseline; got != 0 {
		t.Errorf("SetDACL sent %d GETATTRs after the capability refusal, want 0", got)
	}
	if srv.ACLFor("a") != nil {
		t.Error("the fake holds an attribute-12 ACL after a refused SetDACL")
	}
}
