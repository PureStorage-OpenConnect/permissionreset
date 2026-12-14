package nfs4acl

import (
	"bytes"
	"encoding/binary"
	"runtime"
	"strings"
	"testing"
)

// corruptCountACL builds a count-prefixed stream whose header claims numACEs
// ACEs followed by filler bytes.
func corruptCountACL(numACEs uint32, filler int) []byte {
	data := make([]byte, 4+filler)
	binary.BigEndian.PutUint32(data[0:4], numACEs)
	return data
}

func TestDecodeACLTruncated(t *testing.T) {
	// Shorter than the 4-byte num_aces header itself.
	for _, data := range [][]byte{nil, {}, {0}, {0, 0}, {0, 0, 0}} {
		if _, err := DecodeACL(data); err == nil {
			t.Errorf("DecodeACL(%d bytes) = nil error, want too-short error", len(data))
		}
	}

	// Claims one ACE, but only 10 bytes follow: not even a 16-byte header.
	data := corruptCountACL(1, 10)
	if _, err := DecodeACL(data); err == nil {
		t.Fatal("DecodeACL(count=1, 10 bytes following) = nil error, want truncated error")
	}
}

// allocDelta reports how many bytes the process allocated while running f.
// TotalAlloc is cumulative and monotonic, so the delta isolates f's own
// allocations (a warm-up call first keeps one-time lazy allocations out).
func allocDelta(t *testing.T, f func()) uint64 {
	t.Helper()
	f()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func TestDecodeACLCountLargerThanBuffer(t *testing.T) {
	// 0xFFFFFFFF ACEs claimed, 16 bytes to back them: the count check must
	// fire before any allocation sized from the header.
	data := corruptCountACL(0xFFFFFFFF, 16)

	for _, fn := range []struct {
		name string
		call func() error
	}{
		{"DecodeACL", func() error { _, err := DecodeACL(data); return err }},
		{"SplitACL", func() error { _, _, _, err := SplitACL(data); return err }},
		{"SplitRaw", func() error { _, _, _, _, err := SplitRaw(data); return err }},
	} {
		err := fn.call()
		if err == nil {
			t.Errorf("%s: nil error for count 0xFFFFFFFF over 16 bytes, want count error", fn.name)
			continue
		}
		if !strings.Contains(err.Error(), "only") {
			t.Errorf("%s: error %q does not mention the byte shortfall", fn.name, err)
		}
		if d := allocDelta(t, func() { fn.call() }); d > 1<<20 {
			t.Errorf("%s: allocated %d bytes rejecting a corrupt count, want under 1 MiB", fn.name, d)
		}
	}
}

func TestACLAtTheLimit(t *testing.T) {
	aces := make([]ACE, MaxACEs)
	for i := range aces {
		aces[i] = ACE{Type: TypeAllow, Flags: 0, Mask: MaskReadData, Who: "EVERYONE@"}
	}
	raw, err := EncodeChecked(aces)
	if err != nil {
		t.Fatalf("EncodeChecked(%d ACEs): %v", MaxACEs, err)
	}

	got, err := DecodeACL(raw)
	if err != nil {
		t.Fatalf("DecodeACL: %v", err)
	}
	if !bytes.Equal(Encode(got), raw) {
		t.Error("DecodeACL round-trip mismatch at MaxACEs")
	}

	daclRaw, daclCount, sacl, err := SplitACL(raw)
	if err != nil {
		t.Fatalf("SplitACL: %v", err)
	}
	if daclCount != MaxACEs || len(sacl) != 0 || !bytes.Equal(daclRaw, raw) {
		t.Errorf("SplitACL: count %d, %d sacl ACEs, daclRaw == raw: %v", daclCount, len(sacl), bytes.Equal(daclRaw, raw))
	}

	saclRaw, _, daclN, saclN, err := SplitRaw(raw)
	if err != nil {
		t.Fatalf("SplitRaw: %v", err)
	}
	if daclN != MaxACEs || saclN != 0 || !bytes.Equal(saclRaw, raw) {
		t.Errorf("SplitRaw: dacl %d, sacl %d, saclRaw == raw: %v", daclN, saclN, bytes.Equal(saclRaw, raw))
	}
}

func TestACLOneOverTheLimit(t *testing.T) {
	aces := make([]ACE, MaxACEs+1)
	for i := range aces {
		aces[i] = ACE{Type: TypeAllow, Mask: MaskReadData, Who: "EVERYONE@"}
	}

	if _, err := EncodeChecked(aces); err == nil {
		t.Fatal("EncodeChecked(MaxACEs+1 ACEs) = nil error, want maximum error")
	} else if !strings.Contains(err.Error(), "maximum of 4096") {
		t.Errorf("EncodeChecked error %q does not name the maximum", err)
	}

	// Hand-build a stream whose count is one over the limit but whose bytes
	// are otherwise a perfectly valid ACL: the byte-count check passes and the
	// MaxACEs check is what must reject it.
	raw := encode(aces)

	want := "more than the maximum of 4096"
	if _, err := DecodeACL(raw); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("DecodeACL: err = %v, want %q", err, want)
	}
	if _, _, _, err := SplitACL(raw); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("SplitACL: err = %v, want %q", err, want)
	}
	if _, _, _, _, err := SplitRaw(raw); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("SplitRaw: err = %v, want %q", err, want)
	}
}

func TestWhoLengthLimit(t *testing.T) {
	maxWho := strings.Repeat("u", MaxWhoLen)

	ok := []ACE{{Type: TypeAllow, Mask: MaskReadData, Who: maxWho}}
	raw, err := EncodeChecked(ok)
	if err != nil {
		t.Fatalf("EncodeChecked with %d-byte who: %v", MaxWhoLen, err)
	}
	got, err := DecodeACL(raw)
	if err != nil {
		t.Fatalf("DecodeACL with %d-byte who: %v", MaxWhoLen, err)
	}
	if got[0].Who != maxWho {
		t.Error("who field did not round-trip at MaxWhoLen")
	}

	over := []ACE{{Type: TypeAllow, Mask: MaskReadData, Who: maxWho + "u"}}
	if _, err := EncodeChecked(over); err == nil {
		t.Error("EncodeChecked with MaxWhoLen+1 who = nil error, want limit error")
	} else if !strings.Contains(err.Error(), "ACE 0: who length 1025 exceeds the maximum of 1024") {
		t.Errorf("EncodeChecked error %q does not name the ACE index and limit", err)
	}
	if _, err := DecodeACL(encode(over)); err == nil {
		t.Error("DecodeACL with MaxWhoLen+1 who = nil error, want limit error")
	}
}

func TestParseACLSpecOverLimit(t *testing.T) {
	lines := make([]string, MaxACEs+1)
	for i := range lines {
		lines[i] = "A::EVERYONE@:r"
	}
	if _, err := ParseACLSpec(lines); err == nil {
		t.Error("ParseACLSpec(MaxACEs+1 lines) = nil error, want maximum error")
	}
}
