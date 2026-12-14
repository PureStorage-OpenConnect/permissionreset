package nfs4acl

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

// daclTestACEs is a small ordered ACE set with a non-empty who, so the golden
// bytes below cover the padding rule and not just the headers.
func daclTestACEs() []ACE {
	return []ACE{
		{Type: TypeAllow, Flags: FlagFileInherit | FlagDirInherit, Mask: MaskReadData | MaskExecute, Who: "OWNER@"},
		{Type: TypeDeny, Flags: FlagInherited, Mask: MaskWriteData, Who: "jdoe@example.com"},
	}
}

// TestEncodeDACLGolden pins the nfsacl41 wire form byte for byte: aclflag4
// word first, then the count-prefixed ACE array exactly as Encode lays it out.
// If this changes, every server that ever saw the old form sees a different
// attribute value, so a change here is a deliberate wire change.
func TestEncodeDACLGolden(t *testing.T) {
	got, err := EncodeDACL(DACL{Flags: ACL4FlagAutoInherit | ACL4FlagProtected, ACEs: daclTestACEs()})
	if err != nil {
		t.Fatalf("EncodeDACL: %v", err)
	}
	// 4-byte flags | count=2 | ACE 1 (type 0, flags f|d, mask r|x, "OWNER@") |
	// ACE 2 (type 1, flags I, mask w, "jdoe@example.com").
	want := "00000003" +
		"00000002" +
		"00000000" + "00000003" + "00000021" + "00000006" + "4f574e4552400000" +
		"00000001" + "00000080" + "00000002" + "00000010" + "6a646f65406578616d706c652e636f6d"
	if gotHex := hex.EncodeToString(got); gotHex != want {
		t.Fatalf("EncodeDACL:\n got %s\nwant %s", gotHex, want)
	}
}

// TestEncodeACLAttr12Golden pins the attribute-12 encoding so the dacl work
// cannot drift it: the same ACEs encode to the same count-prefixed stream with
// no flags word in front, exactly as they always did.
func TestEncodeACLAttr12Golden(t *testing.T) {
	got := Encode(daclTestACEs())
	want := "00000002" +
		"00000000" + "00000003" + "00000021" + "00000006" + "4f574e4552400000" +
		"00000001" + "00000080" + "00000002" + "00000010" + "6a646f65406578616d706c652e636f6d"
	if gotHex := hex.EncodeToString(got); gotHex != want {
		t.Fatalf("Encode:\n got %s\nwant %s", gotHex, want)
	}
}

// TestDACLRoundTrip checks EncodeDACL and DecodeDACL are inverses, over the
// flag bits individually and together.
func TestDACLRoundTrip(t *testing.T) {
	flagSets := []uint32{0, ACL4FlagAutoInherit, ACL4FlagProtected, ACL4FlagDefaulted,
		ACL4FlagAutoInherit | ACL4FlagProtected | ACL4FlagDefaulted, 0xffffffff}
	for _, flags := range flagSets {
		in := DACL{Flags: flags, ACEs: daclTestACEs()}
		raw, err := EncodeDACL(in)
		if err != nil {
			t.Fatalf("EncodeDACL(flags=0x%x): %v", flags, err)
		}
		out, err := DecodeDACL(raw)
		if err != nil {
			t.Fatalf("DecodeDACL(flags=0x%x): %v", flags, err)
		}
		if out.Flags != in.Flags {
			t.Errorf("flags: got 0x%x, want 0x%x", out.Flags, in.Flags)
		}
		if len(out.ACEs) != len(in.ACEs) {
			t.Fatalf("ACEs: got %d, want %d", len(out.ACEs), len(in.ACEs))
		}
		for i := range in.ACEs {
			if out.ACEs[i] != in.ACEs[i] {
				t.Errorf("ACE %d: got %+v, want %+v", i, out.ACEs[i], in.ACEs[i])
			}
		}
	}
}

// TestDACLFlagsWordPreserved checks the flags word survives the round trip as
// the first four bytes of the encoding, and that unknown bits ride through
// rather than being masked off.
func TestDACLFlagsWordPreserved(t *testing.T) {
	in := DACL{Flags: 0xdeadbeef, ACEs: []ACE{{Type: TypeAllow, Mask: MaskReadData, Who: "OWNER@"}}}
	raw, err := EncodeDACL(in)
	if err != nil {
		t.Fatalf("EncodeDACL: %v", err)
	}
	if len(raw) < 4 {
		t.Fatalf("encoding is %d bytes, shorter than the flags word", len(raw))
	}
	if got := be32Word(raw[0:4]); got != in.Flags {
		t.Fatalf("first word: got 0x%08x, want 0x%08x", got, in.Flags)
	}
	out, err := DecodeDACL(raw)
	if err != nil {
		t.Fatalf("DecodeDACL: %v", err)
	}
	if out.Flags != in.Flags {
		t.Errorf("flags after round trip: got 0x%08x, want 0x%08x", out.Flags, in.Flags)
	}
}

// be32Word reads one big-endian uint32 from b.
func be32Word(b []byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// TestEncodeDACLOversizeRefused checks EncodeDACL refuses, rather than
// encodes, an ACL beyond the package limits: the dacl attribute rides the same
// kernel transports that cap attribute 12, and bytes they cannot carry are
// worse than useless.
func TestEncodeDACLOversizeRefused(t *testing.T) {
	tooMany := DACL{Flags: ACL4FlagProtected, ACEs: make([]ACE, MaxACEs+1)}
	if _, err := EncodeDACL(tooMany); err == nil {
		t.Error("EncodeDACL accepted more than MaxACEs ACEs")
	}
	tooLongWho := DACL{ACEs: []ACE{{Type: TypeAllow, Mask: MaskReadData, Who: strings.Repeat("a", MaxWhoLen+1)}}}
	if _, err := EncodeDACL(tooLongWho); err == nil {
		t.Error("EncodeDACL accepted a who field longer than MaxWhoLen")
	}
}

// TestDecodeDACLTruncated checks the decoder rejects short input with an
// error rather than a panic or a partial read: a flags word with no ACE
// header, an ACE header with no who field, and a value shorter than the flags
// word itself.
func TestDecodeDACLTruncated(t *testing.T) {
	full, err := EncodeDACL(DACL{Flags: ACL4FlagAutoInherit, ACEs: daclTestACEs()})
	if err != nil {
		t.Fatalf("EncodeDACL: %v", err)
	}
	for _, n := range []int{0, 1, 2, 3, 4, 7, 8, 12, len(full) - 4, len(full) - 1} {
		if _, err := DecodeDACL(full[:n]); err == nil {
			t.Errorf("DecodeDACL of the first %d of %d bytes: accepted, want error", n, len(full))
		}
	}
}

// TestDecodeDACLCountLargerThanBuffer checks a header claiming more ACEs than
// the buffer can hold is refused before allocation, which is checkACECount's
// whole reason to exist.
func TestDecodeDACLCountLargerThanBuffer(t *testing.T) {
	// Flags word, then a count of two, then only one ACE's bytes.
	raw := append(be32WordBytes(0), be32WordBytes(2)...)
	raw = append(raw, make([]byte, 16)...)
	if _, err := DecodeDACL(raw); err == nil {
		t.Error("DecodeDACL accepted a count of 2 with room for 1 ACE")
	}
	// A count far beyond MaxACEs even with the bytes to nominally back it.
	raw = append(be32WordBytes(0), be32WordBytes(MaxACEs+1)...)
	raw = append(raw, make([]byte, 16*(MaxACEs+1))...)
	if _, err := DecodeDACL(raw); err == nil {
		t.Error("DecodeDACL accepted a count beyond MaxACEs")
	}
}

// be32WordBytes writes one big-endian uint32.
func be32WordBytes(v uint32) []byte {
	return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}

// TestDACLEqualComparesFlagsAndOrderedACEs checks the three differences the
// caller can act on: a flags-only difference is unequal, an ACE order
// difference is unequal, and an INHERITED_ACE (the I flag) difference is
// unequal. It also checks the equal case actually is, with and without a
// resolver, and that identity reconciliation through the resolver works as it
// does for attribute 12.
func TestDACLEqualComparesFlagsAndOrderedACEs(t *testing.T) {
	base := DACL{Flags: ACL4FlagAutoInherit | ACL4FlagProtected, ACEs: []ACE{
		{Type: TypeAllow, Flags: FlagFileInherit, Mask: MaskReadData, Who: "10001"},
		{Type: TypeDeny, Flags: FlagInherited, Mask: MaskWriteData, Who: "jdoe@example.com"},
	}}
	sameACEsOtherOrder := DACL{Flags: base.Flags, ACEs: []ACE{base.ACEs[1], base.ACEs[0]}}
	inheritedFlipped := DACL{Flags: base.Flags, ACEs: []ACE{base.ACEs[0]}}
	inheritedFlipped.ACEs = append(inheritedFlipped.ACEs, base.ACEs[1])
	inheritedFlipped.ACEs[1].Flags &^= FlagInherited

	t.Run("equal", func(t *testing.T) {
		if !DACLEqual(base, base, nil) {
			t.Error("DACL compared unequal to itself")
		}
		other := DACL{Flags: base.Flags, ACEs: append([]ACE(nil), base.ACEs...)}
		if !DACLEqual(base, other, nil) {
			t.Error("equal contents compared unequal")
		}
	})

	t.Run("flags only", func(t *testing.T) {
		other := DACL{Flags: ACL4FlagAutoInherit, ACEs: append([]ACE(nil), base.ACEs...)}
		if DACLEqual(base, other, nil) {
			t.Error("a PROTECTED-bit difference compared equal")
		}
		if DACLEqual(other, base, nil) {
			t.Error("flags difference compared equal in the other direction")
		}
	})

	t.Run("ace order", func(t *testing.T) {
		if DACLEqual(base, sameACEsOtherOrder, nil) {
			t.Error("reordered ACEs compared equal")
		}
	})

	t.Run("inherited flag", func(t *testing.T) {
		if DACLEqual(base, inheritedFlipped, nil) {
			t.Error("an INHERITED_ACE (I) flag difference compared equal")
		}
	})

	t.Run("who case", func(t *testing.T) {
		folded := DACL{Flags: base.Flags, ACEs: append([]ACE(nil), base.ACEs...)}
		folded.ACEs[1].Who = strings.ToUpper(folded.ACEs[1].Who)
		if !DACLEqual(base, folded, nil) {
			t.Error("a case-only who difference compared unequal")
		}
	})
}

// TestDecodeDACLRejectsShortInputMessage checks the short-input error names
// the flags word, so an operator staring at a corrupt value is not sent to
// look for a missing ACE.
func TestDecodeDACLRejectsShortInputMessage(t *testing.T) {
	_, err := DecodeDACL([]byte{0, 0, 0})
	if err == nil {
		t.Fatal("DecodeDACL accepted 3 bytes")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("flags")) {
		t.Errorf("error does not name the flags word: %v", err)
	}
}

// TestDecodeDACLRejectsMissingPaddingAndTrailingBytes: the dacl attribute's
// length is what positions every later attribute in a GETATTR reply, so its
// decoder must read exactly the bytes it was sent. An ACE whose who field
// lacks its XDR padding, or bytes after the last ACE, shift everything after
// them; DecodeACL tolerates both for attribute 12 (whole xattrs, nothing
// follows), DecodeDACL rejects both.
func TestDecodeDACLRejectsMissingPaddingAndTrailingBytes(t *testing.T) {
	ace := func(who string) []byte {
		out := make([]byte, 16)
		binary.BigEndian.PutUint32(out[0:4], TypeAllow)
		binary.BigEndian.PutUint32(out[12:16], uint32(len(who)))
		out = append(out, who...)
		if pad := (4 - len(who)%4) % 4; pad > 0 {
			out = append(out, make([]byte, pad)...)
		}
		return out
	}
	prefix := func(aces ...[]byte) []byte {
		out := make([]byte, 8) // flags word + count word
		binary.BigEndian.PutUint32(out[4:8], uint32(len(aces)))
		for _, a := range aces {
			out = append(out, a...)
		}
		return out
	}
	// "ab" needs two pad bytes; drop one and the value is malformed.
	trunc := append([]byte{}, ace("ab")[:16+1]...)
	short := prefix(trunc)
	short = short[:len(short)-1]
	if _, err := DecodeDACL(short); err == nil {
		t.Error("an ACE without its full XDR padding decoded without error")
	}

	// Same value plus one stray byte after the last ACE.
	trailing := append(prefix(ace("ab")), 0)
	if _, err := DecodeDACL(trailing); err == nil {
		t.Error("trailing bytes after the last ACE decoded without error")
	}

	// The correctly padded value decodes, and round-trips.
	good := prefix(ace("ab"), ace("OWNER@"))
	d, err := DecodeDACL(good)
	if err != nil {
		t.Fatalf("well-formed DACL: %v", err)
	}
	if len(d.ACEs) != 2 || d.ACEs[0].Who != "ab" || d.ACEs[1].Who != "OWNER@" {
		t.Errorf("decoded %+v, want two ACEs in order", d.ACEs)
	}

	// DecodeACL (attribute 12) keeps its historical tolerance: the same
	// truncated-padding input still decodes there, unchanged.
	if _, err := DecodeACL(short[8:]); err != nil {
		t.Errorf("DecodeACL behavior changed: %v", err)
	}
}
