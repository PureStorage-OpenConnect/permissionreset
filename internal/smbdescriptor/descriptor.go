// Package smbdescriptor reads a Windows security descriptor and turns its
// explicit ACEs into the NFSv4 ACE lines a permissionreset spec uses, the
// inverse of internal/saclplan's translation. It exists so the permissionreset-smb
// GUI can offer "copy as target ACL" without owning what a spec means
// (docs/build-spec-spec-json.md, section 2).
//
// It parses three inputs: the `permissionreset-smb inspect` JSON lines, a
// self-relative descriptor (MS-DTYP 2.4.6) and SDDL. All three become the same
// Descriptor, so one translation serves them. It touches no file system and
// resolves no name: a SID becomes a principal only through a map the caller
// supplies.
package smbdescriptor

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Security descriptor control bits (MS-DTYP 2.4.6).
const (
	CtlDaclPresent       = 0x0004
	CtlSaclPresent       = 0x0010
	CtlDaclAutoInherited = 0x0400
	CtlSaclAutoInherited = 0x0800
	CtlDaclProtected     = 0x1000
	CtlSaclProtected     = 0x2000
	CtlSelfRelative      = 0x8000
)

// ACE type codes (MS-DTYP 2.4.4.1) this package names.
const (
	TypeAllow = 0x00
	TypeDeny  = 0x01
	TypeAudit = 0x02
	TypeAlarm = 0x03
)

// ACE is one ACE as stored. Decoded is false for an ACE whose body this
// package does not read (object, callback, label ACEs): Type and Flags are
// then all that is known.
type ACE struct {
	Type    byte
	Flags   byte
	Mask    uint32
	SID     string
	Decoded bool
}

// Descriptor is a decoded security descriptor. HasDacl and HasSacl say whether
// the ACL is present. SaclRead says whether the reader asked for the SACL at
// all: with it true and HasSacl false, the object has no audit ACEs; with it
// false the SACL was never read, so its absence says nothing.
type Descriptor struct {
	Owner    string
	Group    string
	Control  uint16
	HasDacl  bool
	HasSacl  bool
	SaclRead bool
	Dacl     []ACE
	Sacl     []ACE
}

// ParseSelfRelative decodes a self-relative security descriptor. Malformed
// input is refused; nothing is guessed.
func ParseSelfRelative(sd []byte) (*Descriptor, error) {
	if len(sd) < 20 {
		return nil, fmt.Errorf("descriptor is %d bytes, shorter than its 20-byte header", len(sd))
	}
	if sd[0] != 1 {
		return nil, fmt.Errorf("descriptor revision %d, want 1", sd[0])
	}
	control := binary.LittleEndian.Uint16(sd[2:])
	if control&CtlSelfRelative == 0 {
		return nil, errors.New("descriptor is not self-relative")
	}
	offOwner := binary.LittleEndian.Uint32(sd[4:])
	offGroup := binary.LittleEndian.Uint32(sd[8:])
	offSacl := binary.LittleEndian.Uint32(sd[12:])
	offDacl := binary.LittleEndian.Uint32(sd[16:])

	d := &Descriptor{Control: control}
	var err error
	if offOwner != 0 {
		if d.Owner, err = sidAt(sd, offOwner, "owner"); err != nil {
			return nil, err
		}
	}
	if offGroup != 0 {
		if d.Group, err = sidAt(sd, offGroup, "group"); err != nil {
			return nil, err
		}
	}
	if control&CtlDaclPresent != 0 && offDacl != 0 {
		if d.Dacl, err = aclAt(sd, offDacl, "DACL"); err != nil {
			return nil, err
		}
		d.HasDacl = true
	}
	if control&CtlSaclPresent != 0 && offSacl != 0 {
		if d.Sacl, err = aclAt(sd, offSacl, "SACL"); err != nil {
			return nil, err
		}
		d.HasSacl = true
	}
	d.SaclRead = d.HasSacl
	return d, nil
}

func sidAt(sd []byte, off uint32, what string) (string, error) {
	if int64(off) >= int64(len(sd)) {
		return "", fmt.Errorf("%s offset %d is past the %d-byte descriptor", what, off, len(sd))
	}
	s, _, err := parseSID(sd[off:])
	if err != nil {
		return "", fmt.Errorf("%s: %w", what, err)
	}
	return s, nil
}

func aclAt(sd []byte, off uint32, what string) ([]ACE, error) {
	if int64(off) >= int64(len(sd)) {
		return nil, fmt.Errorf("%s offset %d is past the %d-byte descriptor", what, off, len(sd))
	}
	b := sd[off:]
	if len(b) < 8 {
		return nil, fmt.Errorf("%s header is truncated", what)
	}
	size := int(binary.LittleEndian.Uint16(b[2:]))
	count := int(binary.LittleEndian.Uint16(b[4:]))
	if size < 8 || size > len(b) {
		return nil, fmt.Errorf("%s size %d does not fit the descriptor", what, size)
	}
	acl := b[:size]
	aces := make([]ACE, 0, count)
	at := 8
	for i := 0; i < count; i++ {
		if at+4 > len(acl) {
			return nil, fmt.Errorf("%s ACE %d header is past the ACL", what, i)
		}
		aceSize := int(binary.LittleEndian.Uint16(acl[at+2:]))
		if aceSize < 4 || at+aceSize > len(acl) {
			return nil, fmt.Errorf("%s ACE %d size %d does not fit the ACL", what, i, aceSize)
		}
		ace, err := parseACE(acl[at : at+aceSize])
		if err != nil {
			return nil, fmt.Errorf("%s ACE %d: %w", what, i, err)
		}
		aces = append(aces, ace)
		at += aceSize
	}
	return aces, nil
}

func parseACE(b []byte) (ACE, error) {
	a := ACE{Type: b[0], Flags: b[1]}
	switch a.Type {
	case TypeAllow, TypeDeny, TypeAudit, TypeAlarm:
		body := b[4:]
		if len(body) < 4+8 {
			return ACE{}, errors.New("body is shorter than a mask and a SID")
		}
		a.Mask = binary.LittleEndian.Uint32(body)
		sid, _, err := parseSID(body[4:])
		if err != nil {
			return ACE{}, err
		}
		a.SID = sid
		a.Decoded = true
	}
	return a, nil
}

// parseSID decodes a binary SID (MS-DTYP 2.4.2) and returns its string form
// and its length in bytes.
func parseSID(b []byte) (string, int, error) {
	if len(b) < 8 {
		return "", 0, errors.New("SID is truncated")
	}
	if b[0] != 1 {
		return "", 0, fmt.Errorf("SID revision %d, want 1", b[0])
	}
	n := int(b[1])
	if n > 15 {
		return "", 0, fmt.Errorf("SID has %d sub-authorities, at most 15", n)
	}
	need := 8 + 4*n
	if len(b) < need {
		return "", 0, errors.New("SID is truncated")
	}
	var auth uint64
	for _, c := range b[2:8] {
		auth = auth<<8 | uint64(c)
	}
	var sb strings.Builder
	if auth >= 1<<32 {
		fmt.Fprintf(&sb, "S-1-0x%X", auth)
	} else {
		fmt.Fprintf(&sb, "S-1-%d", auth)
	}
	for i := 0; i < n; i++ {
		fmt.Fprintf(&sb, "-%d", binary.LittleEndian.Uint32(b[8+4*i:]))
	}
	return sb.String(), need, nil
}

// marshalSID encodes an "S-1-..." string. It is the inverse of parseSID.
func marshalSID(s string) ([]byte, error) {
	parts := strings.Split(s, "-")
	if len(parts) < 3 || parts[0] != "S" || parts[1] != "1" {
		return nil, fmt.Errorf("%q is not an S-1-... SID", s)
	}
	var auth uint64
	if strings.HasPrefix(parts[2], "0x") || strings.HasPrefix(parts[2], "0X") {
		if _, err := fmt.Sscanf(parts[2][2:], "%x", &auth); err != nil {
			return nil, fmt.Errorf("SID %q has a bad authority", s)
		}
	} else if _, err := fmt.Sscanf(parts[2], "%d", &auth); err != nil {
		return nil, fmt.Errorf("SID %q has a bad authority", s)
	}
	subs := parts[3:]
	if len(subs) > 15 {
		return nil, fmt.Errorf("SID %q has more than 15 sub-authorities", s)
	}
	out := make([]byte, 8+4*len(subs))
	out[0] = 1
	out[1] = byte(len(subs))
	for i := 0; i < 6; i++ {
		out[2+i] = byte(auth >> (8 * (5 - i)))
	}
	for i, sub := range subs {
		var v uint32
		if _, err := fmt.Sscanf(sub, "%d", &v); err != nil {
			return nil, fmt.Errorf("SID %q has a bad sub-authority %q", s, sub)
		}
		binary.LittleEndian.PutUint32(out[8+4*i:], v)
	}
	return out, nil
}

// Marshal encodes the descriptor as a self-relative descriptor: owner, group,
// SACL, DACL in that order. ACEs whose body was not decoded cannot be encoded.
func (d *Descriptor) Marshal() ([]byte, error) {
	encACL := func(aces []ACE) ([]byte, error) {
		body := []byte{}
		for i, a := range aces {
			if !a.Decoded {
				return nil, fmt.Errorf("ACE %d: type 0x%02x has no decoded body", i, a.Type)
			}
			sid, err := marshalSID(a.SID)
			if err != nil {
				return nil, err
			}
			size := 8 + len(sid)
			ace := make([]byte, size)
			ace[0], ace[1] = a.Type, a.Flags
			binary.LittleEndian.PutUint16(ace[2:], uint16(size))
			binary.LittleEndian.PutUint32(ace[4:], a.Mask)
			copy(ace[8:], sid)
			body = append(body, ace...)
		}
		hdr := make([]byte, 8)
		hdr[0] = 2
		binary.LittleEndian.PutUint16(hdr[2:], uint16(8+len(body)))
		binary.LittleEndian.PutUint16(hdr[4:], uint16(len(aces)))
		return append(hdr, body...), nil
	}
	control := d.Control | CtlSelfRelative
	control &^= CtlDaclPresent | CtlSaclPresent
	if d.HasDacl {
		control |= CtlDaclPresent
	}
	if d.HasSacl {
		control |= CtlSaclPresent
	}
	out := make([]byte, 20)
	out[0] = 1
	binary.LittleEndian.PutUint16(out[2:], control)
	place := func(slot int, b []byte) {
		binary.LittleEndian.PutUint32(out[slot:], uint32(len(out)))
		out = append(out, b...)
	}
	if d.Owner != "" {
		b, err := marshalSID(d.Owner)
		if err != nil {
			return nil, err
		}
		place(4, b)
	}
	if d.Group != "" {
		b, err := marshalSID(d.Group)
		if err != nil {
			return nil, err
		}
		place(8, b)
	}
	if d.HasSacl {
		b, err := encACL(d.Sacl)
		if err != nil {
			return nil, fmt.Errorf("SACL: %w", err)
		}
		place(12, b)
	}
	if d.HasDacl {
		b, err := encACL(d.Dacl)
		if err != nil {
			return nil, fmt.Errorf("DACL: %w", err)
		}
		place(16, b)
	}
	return out, nil
}
