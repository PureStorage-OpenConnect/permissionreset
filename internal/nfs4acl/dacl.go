package nfs4acl

import (
	"encoding/binary"
	"fmt"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/idmap"
)

// NFSv4.1 aclflag4 bits (RFC 5661 section 5.2 / RFC 8881 section 6.2.2). They
// ride in the first four bytes of the FATTR4_DACL value, ahead of the ACE
// array, and describe how the server arrived at the ACL it returned.
const (
	// ACL4FlagAutoInherit is ACL4_AUTO_INHERIT: the ACL was inherited from its
	// parent and the inheritance flags in the ACEs are meaningful.
	ACL4FlagAutoInherit = 0x00000001
	// ACL4FlagProtected is ACL4_PROTECTED: the ACL does not inherit from its
	// parent, whatever its entries say.
	ACL4FlagProtected = 0x00000002
	// ACL4FlagDefaulted is ACL4_DEFAULTED: the ACL was set by the server's
	// defaults rather than asked for by a client.
	ACL4FlagDefaulted = 0x00000004
)

// DACL is the value of the NFSv4.1 FATTR4_DACL attribute (RFC 8881 attribute
// 58, nfsacl41): a flags word followed by the same ordered ACE array the
// FATTR4_ACL (attribute 12) value carries. Only the DACL is carried; there is
// no SACL attribute written here.
type DACL struct {
	Flags uint32
	ACEs  []ACE
}

// EncodeDACL serializes d into the nfsacl41 wire form: the flags word, then
// the count-prefixed ACE array exactly as Encode lays it out.
//
// The package's size limits apply (the EncodeChecked ACE-count and who-length
// guards), so an ACL the kernel transport could not carry is refused rather
// than encoded.
func EncodeDACL(d DACL) ([]byte, error) {
	body, err := EncodeChecked(d.ACEs)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 4, 4+len(body))
	binary.BigEndian.PutUint32(out[0:4], d.Flags)
	return append(out, body...), nil
}

// DecodeDACL decodes an nfsacl41 value: the flags word, then the
// count-prefixed ACE array. It is the inverse of EncodeDACL.
//
// It rejects input shorter than the flags word, and applies the same guards
// DecodeACL applies to the ACE array (checkACECount against the remaining
// bytes and MaxACEs, per-ACE who lengths against MaxWhoLen, truncated headers
// and truncated who fields), so a corrupt or hostile value cannot make it
// allocate on its header's say-so. Unknown flag bits are preserved, not
// rejected: DACLEqual compares the word exactly, and a value this package
// cannot name is still one a caller may need to write back byte-for-byte.
func DecodeDACL(data []byte) (DACL, error) {
	if len(data) < 4 {
		return DACL{}, fmt.Errorf("DACL data too short for the flags word: %d bytes", len(data))
	}
	flags := binary.BigEndian.Uint32(data[0:4])
	aces, err := DecodeACL(data[4:])
	if err != nil {
		return DACL{}, err
	}
	return DACL{Flags: flags, ACEs: aces}, nil
}

// DACLEqual compares two DACLs: the flags word exactly, then the ordered ACEs
// through ACEsEqualIdent (type/flags/mask exactly, who case-insensitively with
// a resolver applied, the GROUP@ g-flag exception included). There is no
// masking of the ACL4Flag* word: a PROTECTED bit set on one side only is a
// difference, because it changes what the server will do about inheritance.
//
// A nil resolver, or an identity the resolver cannot resolve, degrades to the
// strict comparison, exactly as ACLEqualIdent does for attribute 12.
func DACLEqual(a, b DACL, r idmap.Resolver) bool {
	if a.Flags != b.Flags {
		return false
	}
	return ACEsEqualIdent(a.ACEs, b.ACEs, r)
}
