package evidence

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestEvidenceRecordsACLAttributeOnlyForDACL: a dacl-mode run's manifest names
// the attribute family its records describe; an acl-mode manifest carries no
// acl_attribute key at all, staying byte-identical to what earlier releases
// wrote.
func TestEvidenceRecordsACLAttributeOnlyForDACL(t *testing.T) {
	dacl := filepath.Join(t.TempDir(), "dacl")
	s, err := Open(Options{Dir: dacl, ACLAttribute: "dacl"})
	if err != nil {
		t.Fatal(err)
	}
	if !s.Write("OK: setdacl /data/x") {
		t.Fatal("write refused")
	}
	m, err := s.Close(true)
	if err != nil {
		t.Fatal(err)
	}
	if m.ACLAttribute != "dacl" {
		t.Errorf("manifest ACLAttribute = %q, want dacl", m.ACLAttribute)
	}
	data, err := os.ReadFile(filepath.Join(dacl, ManifestName))
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["acl_attribute"] != "dacl" {
		t.Errorf("manifest json acl_attribute = %v, want dacl", decoded["acl_attribute"])
	}

	acl := filepath.Join(t.TempDir(), "acl")
	s2, err := Open(Options{Dir: acl})
	if err != nil {
		t.Fatal(err)
	}
	if !s2.Write("OK: setxattr /data/x") {
		t.Fatal("write refused")
	}
	m2, err := s2.Close(true)
	if err != nil {
		t.Fatal(err)
	}
	if m2.ACLAttribute != "" {
		t.Errorf("acl-mode manifest ACLAttribute = %q, want empty", m2.ACLAttribute)
	}
	data2, err := os.ReadFile(filepath.Join(acl, ManifestName))
	if err != nil {
		t.Fatal(err)
	}
	var decoded2 map[string]any
	if err := json.Unmarshal(data2, &decoded2); err != nil {
		t.Fatal(err)
	}
	if _, ok := decoded2["acl_attribute"]; ok {
		t.Errorf("acl-mode manifest json carries acl_attribute:\n%s", data2)
	}
}
