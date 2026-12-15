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

// TestDACLModeFlashArrayRefusedUnderOverride pins the client-side half of the
// dacl-mode FlashArray refusal: the unsafe server override admits a FlashArray
// for protocol probes, but a client built with RefuseFlashArray refuses the
// same identification even with the override set -- the dacl mode has nothing
// to do on a server that does not offer attribute 58, whatever the override
// was needed for. The fake advertises bit 58, so the refusal can only come
// from the identity, and the run layer's half of the wiring is pinned by
// TestDACLModeRefusesFlashArrayEvenUnderOverride in internal/run.
func TestDACLModeFlashArrayRefusedUnderOverride(t *testing.T) {
	srv := startFakeServer(t,
		withMaxFileSize(1<<46),
		withImplID("purestorage.com", faImplName))
	defer srv.Close()

	cl, err := newTestClientErr(t, srv, Config{Connections: 1, AllowNonPureServer: true, RefuseFlashArray: true})
	if err == nil {
		cl.Close()
		t.Fatal("dacl mode admitted a FlashArray under the unsafe server override")
	}
	if !errors.Is(err, ErrFlashArrayNotSupported) {
		t.Fatalf("err = %v, want ErrFlashArrayNotSupported", err)
	}
	// Zero writes: the refusal happens at the identity gate, before the export
	// is resolved, let alone any SETATTR sent.
	if got := srv.CallCount(uint32(xdr.OP_SETATTR)); got != 0 {
		t.Errorf("refused client sent %d SETATTRs, want 0", got)
	}
}

// TestEncodedDACLLengthRejectsShortValues walks every value shorter than the
// flags word plus the ACE count through the reference decode path -- the
// attribute-length walker the generated decoder uses to find where attr 58
// ends -- and requires an error, never a panic. A flags-only reply (4 bytes)
// used to pass the 4-byte check and then read the ACE count at b[4:8].
func TestEncodedDACLLengthRejectsShortValues(t *testing.T) {
	bitmap := attributeBitmap([]uint32{fattr4DACL})
	for n := 0; n < 8; n++ {
		attrs := make([]byte, n)
		for i := range attrs {
			attrs[i] = 0xA5
		}
		decoded, err := DecodeAttrList(bitmap, attrs)
		if err == nil {
			t.Errorf("%d-byte FATTR4_DACL decoded without error: %v", n, decoded)
		}
	}

	// A truncated ACE: flags word and ACE count present, the ACE header not.
	aceCount := append(make([]byte, 4), 0, 0, 0, 1) // flags 0, one ACE
	attrs := append(aceCount, 0, 0, 0, 0, 0, 0, 0, 0)
	if _, err := DecodeAttrList(bitmap, attrs); err == nil {
		t.Error("a DACL whose only ACE is truncated decoded without error")
	}

	// A complete zero-ACE DACL is the flags word plus the (empty) ACE array's
	// count word: 8 bytes, and it decodes.
	attrs = []byte{0, 0, 0, 2, 0, 0, 0, 0} // flags: PROTECTED, no ACEs
	decoded, err := DecodeAttrList(bitmap, attrs)
	if err != nil {
		t.Fatalf("zero-ACE DACL: %v", err)
	}
	if len(decoded[fattr4DACL]) != 8 {
		t.Errorf("zero-ACE DACL decoded to %d bytes, want 8", len(decoded[fattr4DACL]))
	}
}

// TestReferenceDecodeRejectsTruncatedDACLReply runs a truncated FATTR4_DACL
// through the full reference reply path -- a marshalled GETATTR COMPOUND
// parsed by ParseCompound -- and requires the same error, not a panic. The
// fast decoder declines unknown-width tails into this path, so a malformed
// attribute must fail here cleanly.
func TestReferenceDecodeRejectsTruncatedDACLReply(t *testing.T) {
	bitmap, attrs := EncodeAttrList([]uint32{fattr4DACL}, [][]byte{{0, 0, 0, 2, 0, 0, 0, 1, 0, 0}})
	res := xdr.Nfs_resop4{Resop: xdr.OP_GETATTR}
	res.Opgetattr().Status = xdr.NFS4_OK
	*res.Opgetattr().Resok4() = xdr.GETATTR4resok{Obj_attributes: xdr.Fattr4{Attrmask: bitmap, Attr_vals: attrs}}
	reply := xdr.COMPOUND4res{Status: xdr.NFS4_OK, Resarray: []xdr.Nfs_resop4{res}}
	var buf bytes.Buffer
	reply.XdrMarshal(xdr.XdrOut{Out: &buf}, "")

	fastDecodeEnabled = false
	defer func() { fastDecodeEnabled = true }()
	status, parsed, err := ParseCompound(buf.Bytes())
	if err != nil {
		t.Fatalf("ParseCompound: %v", err)
	}
	// The generated decoder parses fattr4 opaquely; the attribute walk that
	// locates attr 58's end is getAttrResult's DecodeAttrList.
	if _, err := getAttrResult(parsed[0]); err == nil {
		t.Errorf("status %d: a GETATTR reply with a truncated FATTR4_DACL decoded without error", status)
	}
}

// TestDACLAdvertisedButRejectedMapsToErrDACLNotSupported: a server may
// advertise bit 58 and still answer a read of the attribute with
// NFS4ERR_ATTRNOTSUPP; GetDACL maps that onto ErrDACLNotSupported like the
// write path does (TestSetDACLAttrNotSuppMapsToErrDACLNotSupported), so the
// caller's refusal names the dacl attribute either way.
func TestDACLAdvertisedButRejectedMapsToErrDACLNotSupported(t *testing.T) {
	srv := startFakeServer(t)
	srv.AddTree(daclTestTree())
	cl := newTestClient(t, srv, Config{Connections: 1, Export: "/fs"})
	if _, err := cl.SupportsDACL(context.Background()); err != nil {
		t.Fatalf("SupportsDACL: %v", err)
	}
	// The capability probe is done; the next GETATTR is the attribute read.
	srv.InjectOnce(uint32(xdr.OP_GETATTR), errAttrNotSupp)
	_, err := cl.GetDACL(transport.Ref{Path: "/fs/a", FH: []byte("a")})
	if !errors.Is(err, ErrDACLNotSupported) {
		t.Fatalf("GetDACL error = %v, want ErrDACLNotSupported", err)
	}
	if !bytes.Contains([]byte(err.Error()), []byte("NFS4ERR_ATTRNOTSUPP")) {
		t.Errorf("error does not name the original status: %v", err)
	}
}

// TestDACLMixedAttributeReaddirParity: a READDIR reply whose entries carry
// attribute 58 among other attributes decodes identically on the fast path
// and on the generated path, entry by entry and attribute by attribute. The
// fast decoder sizes attr 58 by walking its ACE array; if that walk were
// wrong by one byte, every attribute after it in the same fattr4 -- and every
// value in the entries after it -- would land differently, which is exactly
// what this comparison catches.
func TestDACLMixedAttributeReaddirParity(t *testing.T) {
	dacl, err := nfs4acl.EncodeDACL(daclTestDACL())
	if err != nil {
		t.Fatalf("EncodeDACL: %v", err)
	}
	mode := []byte{0, 0, 0x02, 0x44} // 0o1044
	size := []byte{0, 0, 0, 0, 0, 0, 0, 9}

	entries := &xdr.Entry4{}
	last := entries
	for i, name := range []string{"a", "b", "c"} {
		if i > 0 {
			last.Nextentry = &xdr.Entry4{}
			last = last.Nextentry
		}
		bitmap, vals := EncodeAttrList([]uint32{fattr4Mode, fattr4DACL, fattr4Size},
			[][]byte{mode, dacl, size})
		last.Cookie = uint64(i + 1)
		last.Name = xdr.Component4(name)
		last.Attrs = xdr.Fattr4{Attrmask: bitmap, Attr_vals: vals}
	}

	res := xdr.Nfs_resop4{Resop: xdr.OP_READDIR}
	res.Opreaddir().Status = xdr.NFS4_OK
	*res.Opreaddir().Resok4() = xdr.READDIR4resok{Reply: xdr.Dirlist4{Entries: entries, Eof: true}}
	reply := xdr.COMPOUND4res{Status: xdr.NFS4_OK, Resarray: []xdr.Nfs_resop4{res}}
	var buf bytes.Buffer
	reply.XdrMarshal(xdr.XdrOut{Out: &buf}, "")
	raw := buf.Bytes()

	_, fast, ok, err := decodeCompoundFast(raw)
	if err != nil || !ok {
		t.Fatalf("the fast decoder declined a READDIR carrying attr 58 (ok=%v, err=%v)", ok, err)
	}
	if len(fast) != 1 || len(fast[0].Entries) != 3 {
		t.Fatalf("fast decode: %d results, %d entries", len(fast), len(fast[0].Entries))
	}
	fastAttrsByName := map[string]attrList{}
	for _, fe := range fast[0].Entries {
		fastAttrsByName[string(fe.Name)] = fe.Attrs
	}

	fastDecodeEnabled = false
	defer func() { fastDecodeEnabled = true }()
	_, parsed, err := ParseCompound(raw)
	if err != nil {
		t.Fatalf("ParseCompound: %v", err)
	}
	rd := parsed[0].Opreaddir()
	if uint32(rd.Status) != NFS4_OK {
		t.Fatalf("generated decode status %d", rd.Status)
	}

	// Both sides land on the same per-attribute values within each entry's
	// fattr4: the fast side slices the raw reply, the generated side hands
	// over the generated Fattr4 struct. Comparing by name pairs the entries
	// up; the entry counts above bound the comparison.
	genAttrsByName := map[string]map[uint32][]byte{}
	for gen := rd.Resok4().Reply.Entries; gen != nil; gen = gen.Nextentry {
		attrs, err := DecodeAttrList(gen.Attrs.Attrmask, gen.Attrs.Attr_vals)
		if err != nil {
			t.Fatalf("entry %q: generated fattr4 did not decode: %v", gen.Name, err)
		}
		genAttrsByName[string(gen.Name)] = attrs
	}
	if len(genAttrsByName) != len(fastAttrsByName) {
		t.Fatalf("generated decode produced %d entries, fast produced %d",
			len(genAttrsByName), len(fastAttrsByName))
	}
	for name, fastAttrs := range fastAttrsByName {
		genAttrs, ok := genAttrsByName[name]
		if !ok {
			t.Fatalf("fast decode produced entry %q the generated one did not", name)
		}
		for _, bit := range []uint32{fattr4Mode, fattr4DACL, fattr4Size} {
			fa, _ := fastAttrs.get(bit)
			ga := genAttrs[bit]
			if !bytes.Equal(fa, ga) {
				t.Errorf("entry %q attr %d: fast %x vs generated %x", name, bit, fa, ga)
			}
		}
	}
}

// TestSupportsACLReadsSupportedAttrs checks the acl-attribute question is
// answered from FATTR4_SUPPORTED_ATTRS bit 12, out of the bytes the dacl probe
// already read and cached: a second call sends no GETATTR.
func TestSupportsACLReadsSupportedAttrs(t *testing.T) {
	srv := startFakeServer(t)
	srv.AddTree(daclTestTree())
	cl := newTestClient(t, srv, Config{Connections: 1, Export: "/fs"})
	ctx := context.Background()

	// The dacl probe populates the supported-attrs cache SupportsACLRead reads.
	if _, err := cl.SupportsDACL(ctx); err != nil {
		t.Fatalf("SupportsDACL: %v", err)
	}
	ok, err := cl.SupportsACLRead(ctx)
	if err != nil {
		t.Fatalf("SupportsACLRead: %v", err)
	}
	if !ok {
		t.Fatal("SupportsACLRead = false, want true for a fake advertising bit 12")
	}

	before := srv.CallCount(uint32(xdr.OP_GETATTR))
	if _, err := cl.SupportsACLRead(ctx); err != nil {
		t.Fatalf("second SupportsACLRead: %v", err)
	}
	if got := srv.CallCount(uint32(xdr.OP_GETATTR)) - before; got != 0 {
		t.Fatalf("cached SupportsACLRead sent %d more GETATTRs, want 0", got)
	}
}

// TestSetDACLStaleHandleDoesNotReresolve pins the pinned-handle rule on the
// dacl write: a SETATTR answered NFS4ERR_STALE fails SetDACL, and the fake
// sees no re-lookup and no second SETATTR -- the path is not re-resolved and
// the operation is not retried against whatever object the name now resolves
// to. The audit check that preceded the write read ref's handle; a recovery
// that re-resolved could write an object that check never saw.
func TestSetDACLStaleHandleDoesNotReresolve(t *testing.T) {
	srv := startFakeServer(t)
	srv.AddTree(daclTestTree())
	cl := newTestClient(t, srv, Config{Connections: 1, Export: "/fs"})
	srv.InjectOnce(uint32(xdr.OP_SETATTR), uint32(xdr.NFS4ERR_STALE))

	err := cl.SetDACL(transport.Ref{Path: "/fs/a", FH: []byte("a")}, daclTestDACL())
	if err == nil {
		t.Fatal("SetDACL on a stale handle succeeded, want an error")
	}
	if got := srv.CallCount(uint32(xdr.OP_SETATTR)); got != 1 {
		t.Errorf("stale-handle SetDACL sent %d SETATTRs, want 1 (no retry)", got)
	}
	if got := srv.LookupCount("a"); got != 0 {
		t.Errorf("stale-handle SetDACL re-looked-up %q %d times, want 0 -- the path is not re-resolved", "a", got)
	}
	if srv.DACLFor("a") != nil {
		t.Error("the fake holds a DACL for the object after the refused write")
	}
}

// TestSupportsACLReadFalseWhenBit12Clear: a server advertising bit 58 but not
// bit 12 supports the dacl attribute and still cannot serve the audit check's
// acl-attribute read, so SupportsACLRead is false -- independently of the dacl
// verdict, which stays true.
func TestSupportsACLReadFalseWhenBit12Clear(t *testing.T) {
	srv := startFakeServer(t, withACLAttrDisabled())
	srv.AddTree(daclTestTree())
	cl := newTestClient(t, srv, Config{Connections: 1, Export: "/fs"})
	ctx := context.Background()

	daclOK, err := cl.SupportsDACL(ctx)
	if err != nil || !daclOK {
		t.Fatalf("SupportsDACL = (%v, %v), want (true, nil) for a fake advertising bit 58", daclOK, err)
	}
	before := srv.CallCount(uint32(xdr.OP_GETATTR))
	ok, err := cl.SupportsACLRead(ctx)
	if err != nil {
		t.Fatalf("SupportsACLRead: %v", err)
	}
	if ok {
		t.Fatal("SupportsACLRead = true, want false for a fake with bit 12 clear")
	}
	if got := srv.CallCount(uint32(xdr.OP_GETATTR)) - before; got != 0 {
		t.Errorf("SupportsACLRead after SupportsDACL sent %d more GETATTRs, want 0 (cache hit)", got)
	}
}

// TestSupportsACLReadIndependentOfDACLVerdict: the acl-read answer comes from
// the same cached supported_attrs bytes as the dacl verdict but depends on
// neither the verdict nor the call order. A server advertising bit 12 but not
// bit 58 answers SupportsACLRead true with no error, whichever method is
// called first -- including after SupportsDACL has returned
// ErrDACLNotSupported and cached its no -- and the first SupportsACLRead call
// adds no GETATTR beyond the one probe either order pays.
func TestSupportsACLReadIndependentOfDACLVerdict(t *testing.T) {
	t.Run("SupportsACLRead first", func(t *testing.T) {
		srv := startFakeServer(t, withDACLDisabled())
		srv.AddTree(daclTestTree())
		cl := newTestClient(t, srv, Config{Connections: 1, Export: "/fs"})
		ctx := context.Background()

		// The client's setup may send GETATTRs of its own; measure from here so
		// the assertion counts only the two capability questions.
		before := srv.CallCount(uint32(xdr.OP_GETATTR))
		ok, err := cl.SupportsACLRead(ctx)
		if err != nil {
			t.Fatalf("SupportsACLRead: %v, want a clean true for a fake advertising bit 12 without bit 58", err)
		}
		if !ok {
			t.Fatal("SupportsACLRead = false, want true for a fake advertising bit 12")
		}
		if _, err := cl.SupportsDACL(ctx); !errors.Is(err, ErrDACLNotSupported) {
			t.Fatalf("SupportsDACL error = %v, want ErrDACLNotSupported", err)
		}
		if got := srv.CallCount(uint32(xdr.OP_GETATTR)) - before; got != 1 {
			t.Errorf("both capability questions cost %d GETATTRs, want 1 (one shared probe)", got)
		}
	})

	t.Run("SupportsDACL first", func(t *testing.T) {
		srv := startFakeServer(t, withDACLDisabled())
		srv.AddTree(daclTestTree())
		cl := newTestClient(t, srv, Config{Connections: 1, Export: "/fs"})
		ctx := context.Background()

		if _, err := cl.SupportsDACL(ctx); !errors.Is(err, ErrDACLNotSupported) {
			t.Fatalf("SupportsDACL error = %v, want ErrDACLNotSupported", err)
		}
		before := srv.CallCount(uint32(xdr.OP_GETATTR))
		ok, err := cl.SupportsACLRead(ctx)
		if err != nil {
			t.Fatalf("SupportsACLRead: %v, want a clean true even after the cached dacl refusal", err)
		}
		if !ok {
			t.Fatal("SupportsACLRead = false, want true for a fake advertising bit 12")
		}
		if got := srv.CallCount(uint32(xdr.OP_GETATTR)) - before; got != 0 {
			t.Errorf("first SupportsACLRead after SupportsDACL sent %d more GETATTRs, want 0 (cache hit)", got)
		}
	})
}
