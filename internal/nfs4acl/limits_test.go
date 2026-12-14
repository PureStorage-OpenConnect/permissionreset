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

// splitOverrunACL builds a stream whose final ACE claims whoLen who bytes but
// provides only present bytes after its 16-byte header.
func splitOverrunACL(whoLen uint32, present int) []byte {
	data := make([]byte, 4+16+present)
	binary.BigEndian.PutUint32(data[0:4], 1)
	binary.BigEndian.PutUint32(data[4:8], TypeAllow)
	binary.BigEndian.PutUint32(data[16:20], whoLen)
	return data
}

func TestSplitACLTruncatedPadding(t *testing.T) {
	// who_len 6 ("OWNER@") pads to 8; only 6 who bytes plus 1 pad byte fit, so
	// the padded region ends one byte past the stream. The who bytes themselves
	// fit, so only the padding check can catch this -- SplitACL must error, not
	// slice past len(raw) (a panic when cap(raw) == len(raw), a silent overread
	// when cap is larger). DecodeACL accepts this input by design: it never
	// slices past the who bytes, and that behaviour is left unchanged.
	for _, extraCap := range []bool{false, true} {
		raw := splitOverrunACL(6, 7)
		if extraCap {
			padded := make([]byte, len(raw), len(raw)+64)
			copy(padded, raw)
			raw = padded
		}
		_, _, _, err := SplitACL(raw)
		if err == nil {
			t.Fatalf("SplitACL(extraCap=%v): nil error for a final ACE whose padding runs past the end", extraCap)
		}
		if !strings.Contains(err.Error(), "truncated padding") {
			t.Errorf("SplitACL: err = %v, want truncated padding error", err)
		}
		// DecodeACL's behaviour for this input is deliberately unchanged.
		aces, err := DecodeACL(raw)
		if err != nil || len(aces) != 1 {
			t.Errorf("DecodeACL: err = %v, aces = %d; want unchanged acceptance of trailing pad overrun", err, len(aces))
		}
	}

	// Fewer bytes than the who field itself still reports truncated who, with
	// or without spare capacity, and never panics.
	for _, extraCap := range []bool{false, true} {
		raw := splitOverrunACL(6, 4)
		if extraCap {
			padded := make([]byte, len(raw), len(raw)+64)
			copy(padded, raw)
			raw = padded
		}
		_, _, _, err := SplitACL(raw)
		if err == nil || !strings.Contains(err.Error(), "truncated who") {
			t.Errorf("SplitACL: err = %v, want truncated who error", err)
		}
	}
}

func TestSplitWhoLengthLimit(t *testing.T) {
	// One complete, otherwise-valid ACE whose who field is exactly one byte
	// over the limit, all of it present: the count and byte-count checks pass,
	// so ONLY the MaxWhoLen guard can reject this. Removing SplitACL's or
	// SplitRaw's guard makes this test fail.
	who := strings.Repeat("u", MaxWhoLen+1)
	paddedWho := (len(who) + 3) &^ 3
	raw := make([]byte, 4+16+paddedWho)
	binary.BigEndian.PutUint32(raw[0:4], 1)
	binary.BigEndian.PutUint32(raw[4:8], TypeAllow)
	binary.BigEndian.PutUint32(raw[8:12], 0)
	binary.BigEndian.PutUint32(raw[12:16], MaskReadData)
	binary.BigEndian.PutUint32(raw[16:20], uint32(len(who)))
	copy(raw[20:], who)

	want := "who length 1025 exceeds the maximum of 1024"
	if _, _, _, err := SplitACL(raw); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("SplitACL: err = %v, want %q", err, want)
	}
	if _, _, _, _, err := SplitRaw(raw); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("SplitRaw: err = %v, want %q", err, want)
	}
}

func TestCountBeyondBufferAllocatesNothing(t *testing.T) {
	// Header claims MaxACEs ACEs; 16 bytes back them. The count check must
	// fire before DecodeACL sizes its slice or SplitACL/SplitRaw size their
	// output buffers, on every platform -- a 64 KiB budget fails only if an
	// allocation was sized from the header.
	data := corruptCountACL(MaxACEs, 16)
	for _, fn := range []struct {
		name string
		call func() error
	}{
		{"DecodeACL", func() error { _, err := DecodeACL(data); return err }},
		{"SplitACL", func() error { _, _, _, err := SplitACL(data); return err }},
		{"SplitRaw", func() error { _, _, _, _, err := SplitRaw(data); return err }},
	} {
		if err := fn.call(); err == nil {
			t.Errorf("%s: nil error for count %d over 16 bytes", fn.name, MaxACEs)
		}
		if d := allocDelta(t, func() { fn.call() }); d >= 1<<16 {
			t.Errorf("%s: allocated %d bytes before rejecting the count, want under 64 KiB", fn.name, d)
		}
	}
}
