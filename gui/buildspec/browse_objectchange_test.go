package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
)

func TestReadObjectChangedKeepsProof(t *testing.T) {
	fake := &fakeSess{
		root:    "/export",
		readErr: fmt.Errorf("read object: %w", speccapture.ErrObjectChanged),
	}
	a := browseTestApp(t, fake)
	proveForTest(t, a, "/export/p")

	_, err := a.ReadObject("/export/p/f")
	if !errors.Is(err, speccapture.ErrObjectChanged) {
		t.Fatalf("ReadObject error = %v, want ErrObjectChanged", err)
	}
	if !strings.Contains(err.Error(), "changed") || !strings.Contains(err.Error(), "select") {
		t.Fatalf("ReadObject error %q does not clearly tell the operator to reselect the changed object", err)
	}
	if proofForTest(a) == nil {
		t.Fatal("an object-local change ended the browse proof")
	}
	if a.session() != sess(fake) || fake.wasClosed() {
		t.Fatal("an object-local change detached the live session")
	}
}
