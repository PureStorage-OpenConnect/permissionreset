package run

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/evidence"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs41"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/nfs4acl"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// daclSpec is the same default-only nfsv4 ACL spec the attribute-12 tests use:
// in dacl mode its acl: list becomes the dacl attribute's ACE array.
const daclSpec = nfsv4ApplySpec

// daclFlagsSpec adds a dacl_flags: key, which only dacl mode can honor.
const daclFlagsSpec = "protocol: nfsv4\ndefault:\n  acl:\n    - \"A::OWNER@:rwaDxtTnNcCy\"\n  dacl_flags: [protected]\n"

// fakeDACLTransport wraps a kernel transport over a local tree and records
// which ACL-write paths the run took. The ACL writes themselves are recorded
// and succeed (or are refused) without touching the filesystem, so a test can
// assert exactly which attribute family the run used. ReadDirSetACL and
// GetACLBatch delegate to the embedded transport after counting, so the
// fold/batch paths behave normally when they are legal (acl mode) and their
// absence is provable when they are not (dacl mode).
type fakeDACLTransport struct {
	transport.Transport
	supportsDACL bool
	setACLs      int
	getACLs      int
	getACLBatch  int
	readDirSet   int
	setDACLs     int
	getDACLs     int
	daclRefs     []string
}

func (f *fakeDACLTransport) SupportsDACL(context.Context) (bool, error) {
	return f.supportsDACL, nil
}

func (f *fakeDACLTransport) SetACL(transport.Ref, []byte) error {
	f.setACLs++
	return nil
}

func (f *fakeDACLTransport) GetACL(transport.Ref) ([]byte, error) {
	f.getACLs++
	// An empty but well-formed ACL: the attr-12 apply path parses what it
	// reads back, so nil would fail every object for a reason the test does
	// not care about.
	return nfs4acl.Encode(nil), nil
}

func (f *fakeDACLTransport) GetACLBatch(refs []transport.Ref) ([][]byte, error) {
	f.getACLBatch++
	out := make([][]byte, len(refs))
	for i := range out {
		out[i] = nfs4acl.Encode(nil)
	}
	return out, nil
}

func (f *fakeDACLTransport) ReadDirSetACL(ref transport.Ref, acl []byte) ([]transport.Dirent, bool, error) {
	f.readDirSet++
	return f.Transport.ReadDirSetACL(ref, acl)
}

func (f *fakeDACLTransport) GetDACL(transport.Ref) (nfs4acl.DACL, error) {
	f.getDACLs++
	return nfs4acl.DACL{Flags: nfs4acl.ACL4FlagProtected}, nil
}

func (f *fakeDACLTransport) SetDACL(ref transport.Ref, _ nfs4acl.DACL) error {
	f.setDACLs++
	f.daclRefs = append(f.daclRefs, ref.Path)
	return nil
}

// withFakeDACLTransport points the userspace construction seam at fake over a
// fresh kernel transport for root, and restores the seam on cleanup.
func withFakeDACLTransport(t *testing.T, root string, fake *fakeDACLTransport) {
	t.Helper()
	prev := newUserspaceTransport
	newUserspaceTransport = func(context.Context, nfs41.Config) (transport.Transport, error) {
		k, err := transport.NewKernel(root)
		if err != nil {
			return nil, err
		}
		fake.Transport = k
		return fake, nil
	}
	t.Cleanup(func() { newUserspaceTransport = prev })
}

// runForDACL runs Run over the handoff tree with dacl-mode config filled in
// (userspace transport, one worker), returning stderr and the run error.
func runForDACL(t *testing.T, cfg Config, fake *fakeDACLTransport, specBody string) (string, error) {
	t.Helper()
	root := handoffTree(t)
	specPath, s := writeSpec(t, specBody)
	withFakeDACLTransport(t, root, fake)
	var out, errOut strings.Builder
	cfg.Root, cfg.SpecPath, cfg.Spec = root, specPath, s
	cfg.Transport, cfg.Workers, cfg.BatchSize, cfg.Quiet, cfg.ErrOut = "userspace", 2, 1, true, &errOut
	_, err := Run(context.Background(), cfg, &out)
	return errOut.String(), err
}

// TestDACLModeRefusesKernelTransport: the kernel NFS client has no way to
// write the NFSv4.1 dacl attribute, so dacl mode on it is refused before a
// session is opened or anything is read.
func TestDACLModeRefusesKernelTransport(t *testing.T) {
	stderr, err := runForNote(t, Config{Apply: true, ACLAttribute: "dacl"}, daclSpec)
	if err == nil {
		t.Fatal("dacl mode on the kernel transport was accepted")
	}
	for _, want := range []string{"kernel NFS client cannot write the NFSv4.1 dacl attribute", "--transport=userspace", "FlashArray is not supported in this mode"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("refusal is missing %q:\n%s", want, stderr)
		}
	}
}

// TestDACLModeRefusesSacl: dacl mode writes only the DACL attribute, so both
// the --sacl flag and a spec rule that names sacl: anywhere are refused.
func TestDACLModeRefusesSacl(t *testing.T) {
	saclRuleSpec := "protocol: nfsv4\ndefault:\n  acl:\n    - \"A::OWNER@:rwaDxtTnNcCy\"\n  sacl:\n    - \"U:SF:EVERYONE@:rwaD\"\n"
	for name, tc := range map[string]struct {
		cfg  Config
		spec string
	}{
		"--sacl flag":    {Config{Apply: true, Sacl: true, ACLAttribute: "dacl"}, daclSpec},
		"sacl: rule":     {Config{Apply: true, ACLAttribute: "dacl"}, saclRuleSpec},
		"sacl-only rule": {Config{Apply: true, ACLAttribute: "dacl"}, "protocol: nfsv4\ndefault:\n  sacl: []\n"},
	} {
		stderr, err := runForNote(t, tc.cfg, tc.spec)
		if err == nil {
			t.Errorf("%s: accepted; want refusal\n%s", name, stderr)
			continue
		}
		if !strings.Contains(stderr, "dacl mode") {
			t.Errorf("%s: refusal does not name dacl mode:\n%s", name, stderr)
		}
	}
}

// TestDACLModeRefusesPosixAndSmbSpec: dacl is an NFSv4 attribute, so a spec
// of any other protocol is refused before the transport is constructed.
func TestDACLModeRefusesPosixAndSmbSpec(t *testing.T) {
	for name, s := range map[string]*spec.Spec{
		"posix": {Protocol: "posix"},
		"smb":   {Protocol: "smb"},
	} {
		var errOut strings.Builder
		root := handoffTree(t)
		_, err := Run(context.Background(), Config{
			Root: root, Spec: s, Transport: "kernel", Workers: 1, BatchSize: 1,
			Apply: true, Quiet: true, ACLAttribute: "dacl", ErrOut: &errOut,
		}, &strings.Builder{})
		if err == nil {
			t.Errorf("%s spec accepted in dacl mode", name)
		}
		if !strings.Contains(errOut.String(), "--nfs4-acl-attribute=dacl applies to an nfsv4 spec only") {
			t.Errorf("%s: unexpected refusal:\n%s", name, errOut.String())
		}
	}
}

// TestDACLFlagsWithoutDACLModeRefused: dacl_flags names a word of the dacl
// attribute; the acl attribute has nowhere to put it, so the default mode
// refuses rather than silently dropping the key.
func TestDACLFlagsWithoutDACLModeRefused(t *testing.T) {
	stderr, err := runForNote(t, Config{Apply: true}, daclFlagsSpec)
	if err == nil {
		t.Fatal("dacl_flags accepted without --nfs4-acl-attribute=dacl")
	}
	if !strings.Contains(stderr, "dacl_flags needs --nfs4-acl-attribute=dacl") {
		t.Errorf("unexpected refusal:\n%s", stderr)
	}
}

// TestDACLModeRefusesServerWithoutCapability: a userspace server that does not
// offer the dacl attribute (or a transport that cannot write it at all) is
// refused after the connection, with zero writes sent and no fallback to the
// acl attribute.
func TestDACLModeRefusesServerWithoutCapability(t *testing.T) {
	t.Run("server without the attribute", func(t *testing.T) {
		fake := &fakeDACLTransport{supportsDACL: false}
		stderr, err := runForDACL(t, Config{Apply: true, ACLAttribute: "dacl"}, fake, daclSpec)
		if err == nil {
			t.Fatal("server without the dacl attribute was accepted")
		}
		if !strings.Contains(stderr, "does not offer the NFSv4.1 dacl attribute") ||
			!strings.Contains(stderr, "does not fall back") {
			t.Errorf("unexpected refusal:\n%s", stderr)
		}
		if fake.setDACLs != 0 || fake.setACLs != 0 || fake.readDirSet != 0 {
			t.Errorf("refused run wrote: SetDACL %d, SetACL %d, ReadDirSetACL %d",
				fake.setDACLs, fake.setACLs, fake.readDirSet)
		}
	})
	t.Run("transport without DACL support", func(t *testing.T) {
		// A transport that does not implement DACLTransport at all: the seam
		// hands back a bare kernel transport.
		root := handoffTree(t)
		prev := newUserspaceTransport
		newUserspaceTransport = func(context.Context, nfs41.Config) (transport.Transport, error) {
			return transport.NewKernel(root)
		}
		t.Cleanup(func() { newUserspaceTransport = prev })
		specPath, s := writeSpec(t, daclSpec)
		var out, errOut strings.Builder
		_, err := Run(context.Background(), Config{
			Root: root, SpecPath: specPath, Spec: s, Transport: "userspace",
			Workers: 2, BatchSize: 1, Apply: true, Quiet: true,
			ACLAttribute: "dacl", ErrOut: &errOut,
		}, &out)
		if err == nil {
			t.Fatal("transport without DACL support was accepted")
		}
		if !strings.Contains(errOut.String(), "--transport=userspace") {
			t.Errorf("unexpected refusal:\n%s", errOut.String())
		}
	})
}

// TestDACLModeRefusesFlashArray: a userspace connection that identifies the
// server as a FlashArray is refused, and the message says why in the mode's
// own terms: FlashArray offers no dacl attribute.
func TestDACLModeRefusesFlashArray(t *testing.T) {
	prev := newUserspaceTransport
	newUserspaceTransport = func(context.Context, nfs41.Config) (transport.Transport, error) {
		return nil, nfs41.ErrFlashArrayNotSupported
	}
	t.Cleanup(func() { newUserspaceTransport = prev })
	root := handoffTree(t)
	specPath, s := writeSpec(t, daclSpec)
	var out, errOut strings.Builder
	_, err := Run(context.Background(), Config{
		Root: root, SpecPath: specPath, Spec: s, Transport: "userspace",
		Workers: 1, BatchSize: 1, Apply: true, Quiet: true,
		ACLAttribute: "dacl", ErrOut: &errOut,
	}, &out)
	if err == nil {
		t.Fatal("FlashArray accepted in dacl mode")
	}
	if !errors.Is(err, nfs41.ErrFlashArrayNotSupported) {
		t.Errorf("err = %v, want ErrFlashArrayNotSupported", err)
	}
	if !strings.Contains(errOut.String(), "FlashArray does not offer the NFSv4.1 dacl attribute") {
		t.Errorf("refusal does not name FlashArray's missing dacl attribute:\n%s", errOut.String())
	}
}

// TestDACLModeDisablesFoldedWriteAndBatchRead: the folded directory write and
// the batched ACL read are attribute-12 mechanisms; in dacl mode every object,
// directories included, goes through SetDACL and neither fold nor batch is
// ever taken.
func TestDACLModeDisablesFoldedWriteAndBatchRead(t *testing.T) {
	fake := &fakeDACLTransport{supportsDACL: true}
	stderr, err := runForDACL(t, Config{Apply: true, ACLAttribute: "dacl"}, fake, daclSpec)
	if err != nil {
		t.Fatalf("dacl apply: %v\n%s", err, stderr)
	}
	if fake.readDirSet != 0 {
		t.Errorf("dacl mode used the folded directory write %d times", fake.readDirSet)
	}
	if fake.getACLBatch != 0 {
		t.Errorf("dacl mode used the batched acl-attribute read %d times", fake.getACLBatch)
	}
	if fake.setACLs != 0 || fake.getACLs != 0 {
		t.Errorf("dacl mode touched the acl attribute: SetACL %d, GetACL %d", fake.setACLs, fake.getACLs)
	}
	if fake.setDACLs == 0 {
		t.Fatal("dacl mode wrote nothing through SetDACL, so the assertions above prove nothing")
	}
	sawDir := false
	for _, p := range fake.daclRefs {
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			sawDir = true
		}
	}
	if !sawDir {
		t.Errorf("no directory went through SetDACL; refs: %v", fake.daclRefs)
	}
}

// TestDACLModeNoteOnceAndSilenceable: dacl mode prints its own NOTE, once per
// invocation, silenced by --no-inheritance-note and by the shared
// InheritanceNoted flag, and it never prints the attribute-12 NOTE.
func TestDACLModeNoteOnceAndSilenceable(t *testing.T) {
	daclNote := "NOTE: --nfs4-acl-attribute=dacl writes the NFSv4.1 DACL attribute"
	stderr, err := runForDACL(t, Config{Apply: true, ACLAttribute: "dacl"}, &fakeDACLTransport{supportsDACL: true}, daclSpec)
	if err != nil {
		t.Fatalf("dacl apply: %v\n%s", err, stderr)
	}
	if got := strings.Count(stderr, daclNote); got != 1 {
		t.Errorf("dacl NOTE printed %d times, want 1\n%s", got, stderr)
	}
	if got := strings.Count(stderr, applyNoteFirstSentence); got != 0 {
		t.Errorf("dacl apply carries the attribute-12 NOTE %d times, want 0\n%s", got, stderr)
	}

	// The shared once-per-invocation flag silences the second run.
	noted := sharedNotedForDACL(t)
	if noted != 0 {
		t.Errorf("second run of the invocation printed the NOTE %d times, want 0", noted)
	}

	// --no-inheritance-note silences it outright.
	fake := &fakeDACLTransport{supportsDACL: true}
	stderr, err = runForDACL(t, Config{Apply: true, ACLAttribute: "dacl", NoInheritanceNote: true}, fake, daclSpec)
	if err != nil {
		t.Fatalf("dacl apply: %v\n%s", err, stderr)
	}
	if strings.Contains(stderr, daclNote) {
		t.Errorf("NoInheritanceNote apply still printed the dacl NOTE\n%s", stderr)
	}
}

// sharedNotedForDACL runs two dacl applies sharing one InheritanceNoted flag
// and returns how many times the second printed the dacl NOTE.
func sharedNotedForDACL(t *testing.T) int {
	t.Helper()
	root := handoffTree(t)
	specPath, s := writeSpec(t, daclSpec)
	fake := &fakeDACLTransport{supportsDACL: true}
	withFakeDACLTransport(t, root, fake)
	noted := new(atomic.Bool)
	var count int
	for i := 0; i < 2; i++ {
		var out, errOut strings.Builder
		_, err := Run(context.Background(), Config{
			Root: root, SpecPath: specPath, Spec: s, Transport: "userspace",
			Workers: 2, BatchSize: 1, Apply: true, Quiet: true,
			ACLAttribute: "dacl", InheritanceNoted: noted, ErrOut: &errOut,
		}, &out)
		if err != nil {
			t.Fatalf("run %d: %v\n%s", i, err, errOut.String())
		}
		if i == 1 {
			count = strings.Count(errOut.String(), "NOTE: --nfs4-acl-attribute=dacl")
		}
	}
	return count
}

// TestDACLModeEndToEndWritesSetDACLOnly: with a fake DACLTransport behind the
// userspace seam, a full dacl-mode apply writes every object through SetDACL
// and never through SetACL, ReadDirSetACL or GetACLBatch, and the per-object
// records name the dacl write.
func TestDACLModeEndToEndWritesSetDACLOnly(t *testing.T) {
	fake := &fakeDACLTransport{supportsDACL: true}
	root := handoffTree(t)
	specPath, s := writeSpec(t, daclSpec)
	withFakeDACLTransport(t, root, fake)
	ev := newEvidence(t, evidence.Options{})
	var out, errOut strings.Builder
	res, err := Run(context.Background(), Config{
		Root: root, SpecPath: specPath, Spec: s, Transport: "userspace",
		Workers: 2, BatchSize: 1, Apply: true, Quiet: true,
		ACLAttribute: "dacl", Evidence: ev, ErrOut: &errOut,
	}, &out)
	if err != nil {
		t.Fatalf("dacl apply: %v\n%s", err, errOut.String())
	}
	if fake.setDACLs == 0 {
		t.Fatal("no SetDACL call was recorded")
	}
	if fake.setACLs != 0 || fake.getACLs != 0 || fake.getACLBatch != 0 || fake.readDirSet != 0 {
		t.Errorf("dacl apply used an attribute-12 path: SetACL %d GetACL %d GetACLBatch %d ReadDirSetACL %d",
			fake.setACLs, fake.getACLs, fake.getACLBatch, fake.readDirSet)
	}
	text := evidenceText(t, ev, res)
	if !strings.Contains(text, "OK: setdacl") {
		t.Errorf("evidence records no setdacl write:\n%s", text)
	}
	if strings.Contains(text, "setxattr nfs4_acl") {
		t.Errorf("evidence records an attribute-12 write:\n%s", text)
	}
}
