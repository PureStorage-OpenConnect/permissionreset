package partition

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestPartitionStateACLAttributeMismatchRefused: the state records the run's
// --nfs4-acl-attribute, and a --resume whose attribute differs is refused
// before any partition is skipped -- in both directions. The recorded
// partitions were written through one attribute family; finishing them through
// the other would mix two.
func TestPartitionStateACLAttributeMismatchRefused(t *testing.T) {
	p := loadTree(t)

	// A dacl-mode run records dacl; resuming it without the flag is refused.
	if _, err := Execute(context.Background(), p, Options{Mode: ModeApply, ACLAttribute: "dacl", ToolVersion: "v1"}, (&fakeRunner{fail: map[string]bool{"a": true}}).run); err == nil {
		t.Fatal("first run completed; want a failed partition to resume from")
	}
	_, err := Execute(context.Background(), p, Options{Mode: ModeApply, Resume: true, ToolVersion: "v1"}, (&fakeRunner{}).run)
	if err == nil || !strings.Contains(err.Error(), "--nfs4-acl-attribute") {
		t.Fatalf("resume without dacl: err = %v, want an --nfs4-acl-attribute refusal", err)
	}

	// The recorded state carries the field.
	data, err := os.ReadFile(filepath.Join(p.StateDir, StateName))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"acl_attribute": "dacl"`) {
		t.Fatalf("state does not record the attribute:\n%s", data)
	}

	// Same value: accepted, and completed partitions are still skipped.
	f := &fakeRunner{}
	if _, err := Execute(context.Background(), p, Options{Mode: ModeApply, Resume: true, ACLAttribute: "dacl", ToolVersion: "v1"}, f.run); err != nil {
		t.Fatalf("resume with the same attribute: %v", err)
	}

	// And a state written without the flag (acl attribute) refuses a dacl
	// resume: write one fresh state with no attribute recorded.
	q := loadTree(t)
	st := newState(q, ModeApply, false, "v1", nil, "")
	st.Partitions[0].Status = StatusComplete
	st.Partitions[0].Attempts = []Attempt{{N: 1, HandedOff: []string{"/data/a", "/data/b", "/data/c"}}}
	if err := os.MkdirAll(q.StateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := st.save(q.StateDir); err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(context.Background(), q, Options{Mode: ModeApply, Resume: true, ACLAttribute: "dacl", ToolVersion: "v1"}, (&fakeRunner{}).run); err == nil || !strings.Contains(err.Error(), "--nfs4-acl-attribute") {
		t.Fatalf("acl state resumed with dacl: err = %v, want an --nfs4-acl-attribute refusal", err)
	}
	f2 := &fakeRunner{}
	if _, err := Execute(context.Background(), q, Options{Mode: ModeApply, Resume: true, ToolVersion: "v1"}, f2.run); err != nil {
		t.Fatalf("acl state resumed without the flag: %v", err)
	}
	if !reflect.DeepEqual(f2.ran, []string{"a", "b", "c"}) {
		t.Errorf("resume ran %v, want [a b c]", f2.ran)
	}
}

// TestLegacyPartitionStateDecodesAsACL: a state file written before
// acl_attribute existed decodes without it, which is the legacy meaning (the
// acl attribute), so such a state resumes with the default and is refused with
// dacl -- and its bytes carry no acl_attribute key at all.
func TestLegacyPartitionStateDecodesAsACL(t *testing.T) {
	p := loadTree(t)
	st := newState(p, ModeApply, false, "v1", nil, "")
	st.Partitions[0].Status = StatusComplete
	st.Partitions[0].Attempts = []Attempt{{N: 1, HandedOff: []string{"/data/a", "/data/b", "/data/c"}}}
	if err := os.MkdirAll(p.StateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := st.save(p.StateDir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(p.StateDir, StateName))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "acl_attribute") {
		t.Fatalf("acl-mode state must not carry the field:\n%s", data)
	}

	if _, err := Execute(context.Background(), p, Options{Mode: ModeApply, Resume: true, ACLAttribute: "dacl", ToolVersion: "v1"}, (&fakeRunner{}).run); err == nil || !strings.Contains(err.Error(), "--nfs4-acl-attribute") {
		t.Errorf("legacy state resumed with dacl: err = %v, want an --nfs4-acl-attribute refusal", err)
	}

	f := &fakeRunner{}
	if _, err := Execute(context.Background(), p, Options{Mode: ModeApply, Resume: true, ToolVersion: "v1"}, f.run); err != nil {
		t.Fatalf("legacy state resumed without the flag: %v", err)
	}
	if !reflect.DeepEqual(f.ran, []string{"a", "b", "c"}) {
		t.Errorf("resume ran %v, want [a b c]", f.ran)
	}
}
