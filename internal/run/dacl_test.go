package run

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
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

	// lacksACLRead inverts SupportsACLRead so only the test that needs a
	// server without the acl attribute sets anything; the zero value is the
	// supported case every other test assumes.
	lacksACLRead bool

	// mu guards the counters and paths below. The apply workers run
	// concurrently, so an unsynchronized counter is a data race the race
	// detector catches, not a theoretical one.
	mu          sync.Mutex
	setACLs     int
	getACLs     int
	getACLBatch int
	readDirSet  int
	setDACLs    int
	getDACLs    int
	daclRefs    []string
}

func (f *fakeDACLTransport) counts() (setACLs, getACLs, getACLBatch, readDirSet, setDACLs, getDACLs int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.setACLs, f.getACLs, f.getACLBatch, f.readDirSet, f.setDACLs, f.getDACLs
}

func (f *fakeDACLTransport) daclPaths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.daclRefs...)
}

func (f *fakeDACLTransport) SupportsDACL(context.Context) (bool, error) {
	return f.supportsDACL, nil
}

func (f *fakeDACLTransport) SupportsACLRead(context.Context) (bool, error) {
	return !f.lacksACLRead, nil
}

func (f *fakeDACLTransport) SetACL(transport.Ref, []byte) error {
	f.mu.Lock()
	f.setACLs++
	f.mu.Unlock()
	return nil
}

func (f *fakeDACLTransport) GetACL(transport.Ref) ([]byte, error) {
	f.mu.Lock()
	f.getACLs++
	f.mu.Unlock()
	// An empty but well-formed ACL: the attr-12 apply path parses what it
	// reads back, so nil would fail every object for a reason the test does
	// not care about.
	return nfs4acl.Encode(nil), nil
}

func (f *fakeDACLTransport) GetACLBatch(refs []transport.Ref) ([][]byte, error) {
	f.mu.Lock()
	f.getACLBatch++
	f.mu.Unlock()
	out := make([][]byte, len(refs))
	for i := range out {
		out[i] = nfs4acl.Encode(nil)
	}
	return out, nil
}

func (f *fakeDACLTransport) ReadDirSetACL(ref transport.Ref, acl []byte) ([]transport.Dirent, bool, error) {
	f.mu.Lock()
	f.readDirSet++
	f.mu.Unlock()
	return f.Transport.ReadDirSetACL(ref, acl)
}

func (f *fakeDACLTransport) GetDACL(transport.Ref) (nfs4acl.DACL, error) {
	f.mu.Lock()
	f.getDACLs++
	f.mu.Unlock()
	return nfs4acl.DACL{Flags: nfs4acl.ACL4FlagProtected}, nil
}

func (f *fakeDACLTransport) SetDACL(ref transport.Ref, _ nfs4acl.DACL) error {
	f.mu.Lock()
	f.setDACLs++
	f.daclRefs = append(f.daclRefs, ref.Path)
	f.mu.Unlock()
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
	// dacl mode requires --one-filesystem (CheckDACLMode); every test that
	// means to get past the guards sets it here.
	cfg.OneFilesystem = true
	_, err := Run(context.Background(), cfg, &out)
	return errOut.String(), err
}

// auditProofSpy records the SetDACL count a run had reached at each
// audit-bypass proof call.
type auditProofSpy struct {
	mu    sync.Mutex
	calls []int
}

func (s *auditProofSpy) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

// writesAt returns the SetDACL count recorded at the i-th proof call (0-based).
func (s *auditProofSpy) writesAt(i int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[i]
}

// spyAuditProof replaces proveAuditBypass with a stub that records and passes.
// A real proof needs a live NFSv4 filesystem -- the probe writes
// system.nfs4_acl, which the local kernel transport behind fakeDACLTransport
// refuses -- so every test that runs a real dacl apply past the guards stands
// in for the proof the same way the attribute-12 tests stand in for
// runPreflight with passPreflight. The seam is restored on cleanup.
func spyAuditProof(t *testing.T, fake *fakeDACLTransport) *auditProofSpy {
	t.Helper()
	spy := &auditProofSpy{}
	prev := proveAuditBypass
	proveAuditBypass = func(transport.Transport, Config, io.Writer) error {
		_, _, _, _, setDACLs, _ := fake.counts()
		spy.mu.Lock()
		spy.calls = append(spy.calls, setDACLs)
		spy.mu.Unlock()
		return nil
	}
	t.Cleanup(func() { proveAuditBypass = prev })
	return spy
}

// failAuditProof replaces proveAuditBypass with a stub that fails, for the
// test that pins the refusal: a run whose proof fails writes nothing.
func failAuditProof(t *testing.T) {
	t.Helper()
	prev := proveAuditBypass
	proveAuditBypass = func(transport.Transport, Config, io.Writer) error {
		return errors.New("audit bypass proof failed (stub)")
	}
	t.Cleanup(func() { proveAuditBypass = prev })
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
		if _, _, _, rds, sds, _ := fake.counts(); sds != 0 || rds != 0 {
			t.Errorf("refused run wrote: SetDACL %d, ReadDirSetACL %d", sds, rds)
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
			OneFilesystem: true, ACLAttribute: "dacl", ErrOut: &errOut,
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
		OneFilesystem: true, ACLAttribute: "dacl", ErrOut: &errOut,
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
	spyAuditProof(t, fake)
	stderr, err := runForDACL(t, Config{Apply: true, ACLAttribute: "dacl"}, fake, daclSpec)
	if err != nil {
		t.Fatalf("dacl apply: %v\n%s", err, stderr)
	}
	setACLs, getACLs, getACLBatch, readDirSet, setDACLs, _ := fake.counts()
	if readDirSet != 0 {
		t.Errorf("dacl mode used the folded directory write %d times", readDirSet)
	}
	if getACLBatch != 0 {
		t.Errorf("dacl mode used the batched acl-attribute read %d times", getACLBatch)
	}
	if setACLs != 0 {
		t.Errorf("dacl mode wrote the acl attribute: SetACL %d", setACLs)
	}
	if getACLs != setDACLs {
		t.Errorf("dacl mode read the acl attribute %d times for %d SetDACL writes, want one audit check read per write", getACLs, setDACLs)
	}
	if setDACLs == 0 {
		t.Fatal("dacl mode wrote nothing through SetDACL, so the assertions above prove nothing")
	}
	sawDir := false
	for _, p := range fake.daclPaths() {
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			sawDir = true
		}
	}
	if !sawDir {
		t.Errorf("no directory went through SetDACL; refs: %v", fake.daclPaths())
	}
}

// TestDACLModeNoteOnceAndSilenceable: dacl mode prints its own NOTE, once per
// invocation, silenced by --no-inheritance-note and by the shared
// InheritanceNoted flag, and it never prints the attribute-12 NOTE.
func TestDACLModeNoteOnceAndSilenceable(t *testing.T) {
	daclNote := "NOTE: --nfs4-acl-attribute=dacl writes the NFSv4.1 DACL attribute"
	fake := &fakeDACLTransport{supportsDACL: true}
	spyAuditProof(t, fake)
	stderr, err := runForDACL(t, Config{Apply: true, ACLAttribute: "dacl"}, fake, daclSpec)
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
	fake = &fakeDACLTransport{supportsDACL: true}
	spyAuditProof(t, fake)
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
	spyAuditProof(t, fake)
	noted := new(atomic.Bool)
	var count int
	for i := 0; i < 2; i++ {
		var out, errOut strings.Builder
		_, err := Run(context.Background(), Config{
			Root: root, SpecPath: specPath, Spec: s, Transport: "userspace",
			Workers: 2, BatchSize: 1, Apply: true, Quiet: true,
			OneFilesystem: true, ACLAttribute: "dacl", InheritanceNoted: noted, ErrOut: &errOut,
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
// records name the dacl write. GetACL runs once per written object: the audit
// check that refuses an object carrying audit ACEs.
func TestDACLModeEndToEndWritesSetDACLOnly(t *testing.T) {
	fake := &fakeDACLTransport{supportsDACL: true}
	root := handoffTree(t)
	specPath, s := writeSpec(t, daclSpec)
	withFakeDACLTransport(t, root, fake)
	spyAuditProof(t, fake)
	ev := newEvidence(t, evidence.Options{})
	var out, errOut strings.Builder
	res, err := Run(context.Background(), Config{
		Root: root, SpecPath: specPath, Spec: s, Transport: "userspace",
		Workers: 2, BatchSize: 1, Apply: true, Quiet: true,
		OneFilesystem: true, ACLAttribute: "dacl", Evidence: ev, ErrOut: &errOut,
	}, &out)
	if err != nil {
		t.Fatalf("dacl apply: %v\n%s", err, errOut.String())
	}
	if _, _, _, _, setDACLs, _ := fake.counts(); setDACLs == 0 {
		t.Fatal("no SetDACL call was recorded")
	}
	if _, getACLs, getACLBatch, readDirSet, setDACLs, _ := fake.counts(); getACLs != setDACLs || getACLBatch != 0 || readDirSet != 0 {
		t.Errorf("dacl apply used an attribute-12 write path: GetACL %d (want %d, one audit check per write) GetACLBatch %d ReadDirSetACL %d",
			getACLs, setDACLs, getACLBatch, readDirSet)
	}
	if setACLs, _, _, _, _, _ := fake.counts(); setACLs != 0 {
		t.Errorf("dacl apply wrote the acl attribute: SetACL %d", setACLs)
	}
	text := evidenceText(t, ev, res)
	if !strings.Contains(text, "OK: setdacl") {
		t.Errorf("evidence records no setdacl write:\n%s", text)
	}
	if strings.Contains(text, "setxattr nfs4_acl") {
		t.Errorf("evidence records an attribute-12 write:\n%s", text)
	}
}

// TestDACLModeRequiresOneFilesystem: FATTR4_SUPPORTED_ATTRS is scoped to one
// filesystem, and dacl mode reads it once, on the target root. Without
// --one-filesystem a run can cross onto a filesystem whose answer differs and
// find that out per object, so the mode is refused outright -- on a dry run
// too, which reaches this guard without writing anything.
func TestDACLModeRequiresOneFilesystem(t *testing.T) {
	// runForDACL sets OneFilesystem for the tests that mean to get past the
	// guards; this one builds its own config so the flag is genuinely absent.
	daclWithoutFlag := func(apply bool) (string, error) {
		root := handoffTree(t)
		specPath, s := writeSpec(t, daclSpec)
		fake := &fakeDACLTransport{supportsDACL: true}
		withFakeDACLTransport(t, root, fake)
		var out, errOut strings.Builder
		_, err := Run(context.Background(), Config{
			Root: root, SpecPath: specPath, Spec: s, Transport: "userspace",
			Workers: 2, BatchSize: 1, Apply: apply, Quiet: true,
			ACLAttribute: "dacl", ErrOut: &errOut,
		}, &out)
		return errOut.String(), err
	}

	stderr, err := daclWithoutFlag(true)
	if err == nil {
		t.Fatal("dacl mode without --one-filesystem was accepted")
	}
	if !strings.Contains(stderr, "dacl mode needs --one-filesystem") ||
		!strings.Contains(stderr, "checked once, on the target root") {
		t.Errorf("unexpected refusal:\n%s", stderr)
	}

	// A dry run is refused the same way: the guard runs before any write path
	// exists, and a dry run reads nothing, so there is nothing the flag could
	// be checked against later.
	stderr, err = daclWithoutFlag(false)
	if err == nil {
		t.Fatal("dacl dry run without --one-filesystem was accepted")
	}
	if !strings.Contains(stderr, "dacl mode needs --one-filesystem") {
		t.Errorf("dry run: unexpected refusal:\n%s", stderr)
	}
}

// TestDACLModeRefusesDetailedEvidence: the detailed evidence profile records
// each object's state before the write, and that before-state is not recorded
// from the dacl attribute in this release. A detailed dacl run would promise
// detail it cannot deliver, so the combination is refused before any write.
func TestDACLModeRefusesDetailedEvidence(t *testing.T) {
	fake := &fakeDACLTransport{supportsDACL: true}
	root := handoffTree(t)
	specPath, s := writeSpec(t, daclSpec)
	withFakeDACLTransport(t, root, fake)
	ev := newEvidence(t, evidence.Options{Profile: evidence.ProfileDetailed})
	var out, errOut strings.Builder
	_, err := Run(context.Background(), Config{
		Root: root, SpecPath: specPath, Spec: s, Transport: "userspace",
		Workers: 2, BatchSize: 1, Apply: true, Quiet: true,
		OneFilesystem: true, ACLAttribute: "dacl", Evidence: ev, ErrOut: &errOut,
	}, &out)
	if err == nil {
		t.Fatal("detailed evidence accepted in dacl mode")
	}
	if !strings.Contains(errOut.String(), "--evidence-profile=detailed") ||
		!strings.Contains(errOut.String(), "before-state is not recorded from the dacl attribute") {
		t.Errorf("unexpected refusal:\n%s", errOut.String())
	}
	if _, _, _, _, setDACLs, _ := fake.counts(); setDACLs != 0 {
		t.Errorf("refused run wrote %d DACLs", setDACLs)
	}

	// The compact profile, the default, stays accepted.
	ev2 := newEvidence(t, evidence.Options{})
	fake2 := &fakeDACLTransport{supportsDACL: true}
	root2 := handoffTree(t)
	specPath2, s2 := writeSpec(t, daclSpec)
	withFakeDACLTransport(t, root2, fake2)
	spyAuditProof(t, fake2)
	var out2, errOut2 strings.Builder
	if _, err := Run(context.Background(), Config{
		Root: root2, SpecPath: specPath2, Spec: s2, Transport: "userspace",
		Workers: 2, BatchSize: 1, Apply: true, Quiet: true,
		OneFilesystem: true, ACLAttribute: "dacl", Evidence: ev2, ErrOut: &errOut2,
	}, &out2); err != nil {
		t.Fatalf("compact evidence dacl run: %v\n%s", err, errOut2.String())
	}
}

// TestDACLModeRefusesFlashArrayEvenUnderOverride: the unsafe server override
// exists so protocol probes can run against a FlashArray, not so a dacl run
// can write to one -- FlashArray does not offer the dacl attribute, so dacl
// mode refuses the identification regardless of the override, with zero
// writes. (The client-side refusal under the override is pinned end to end,
// fake server included, by TestDACLModeFlashArrayRefusedUnderOverride in this
// package's nfs41 counterpart; here the run layer must pass the mode down and
// must neither swallow nor reword the sentinel.)
func TestDACLModeRefusesFlashArrayEvenUnderOverride(t *testing.T) {
	// The fake stands in for the userspace client's identity gate: it
	// identifies as a FlashArray, which RefuseFlashArray refuses even under
	// the unsafe override, and which the override alone admits. That makes
	// the assertion measure the wiring -- Run must pass dacl mode down as
	// RefuseFlashArray -- rather than the seam's unconditional opinion.
	flashArraySeam(t, func(cfg nfs41.Config) (transport.Transport, error) {
		if cfg.RefuseFlashArray {
			return nil, nfs41.ErrFlashArrayNotSupported
		}
		k, err := transport.NewKernel(handoffTree(t))
		if err != nil {
			return nil, err
		}
		return k, nil
	})
	root := handoffTree(t)
	specPath, s := writeSpec(t, daclSpec)
	var out, errOut strings.Builder
	_, err := Run(context.Background(), Config{
		Root: root, SpecPath: specPath, Spec: s, Transport: "userspace",
		Workers: 1, BatchSize: 1, Apply: true, Quiet: true,
		OneFilesystem: true, AllowNonPureServer: true,
		ACLAttribute: "dacl", ErrOut: &errOut,
	}, &out)
	if err == nil {
		t.Fatal("FlashArray accepted in dacl mode under the override")
	}
	if !errors.Is(err, nfs41.ErrFlashArrayNotSupported) {
		t.Errorf("err = %v, want ErrFlashArrayNotSupported", err)
	}
	if !strings.Contains(errOut.String(), "FlashArray does not offer the NFSv4.1 dacl attribute") {
		t.Errorf("refusal does not name FlashArray's missing dacl attribute:\n%s", errOut.String())
	}

	// The override still admits a FlashArray outside dacl mode: the refusal is
	// the mode's, not the override's.
	passPreflight(t)
	root = handoffTree(t)
	specPath, s = writeSpec(t, daclSpec)
	fake := &fakeDACLTransport{supportsDACL: true}
	withFakeDACLTransport(t, root, fake)
	var out2, errOut2 strings.Builder
	if _, err := Run(context.Background(), Config{
		Root: root, SpecPath: specPath, Spec: s, Transport: "userspace",
		Workers: 1, BatchSize: 1, Apply: true, Quiet: true,
		OneFilesystem: true, AllowNonPureServer: true, ErrOut: &errOut2,
	}, &out2); err != nil {
		t.Fatalf("acl mode under the override: %v\n%s", err, errOut2.String())
	}
}

// flashArraySeam points the userspace construction seam at decide, which
// receives the config Run assembled (RefuseFlashArray included) and returns
// the transport or the identification refusal.
func flashArraySeam(t *testing.T, decide func(nfs41.Config) (transport.Transport, error)) {
	t.Helper()
	prev := newUserspaceTransport
	newUserspaceTransport = func(ctx context.Context, cfg nfs41.Config) (transport.Transport, error) {
		return decide(cfg)
	}
	t.Cleanup(func() { newUserspaceTransport = prev })
}

// TestDACLModeFoldSelectorNil: the fold selector is what hands the walk the
// attribute-12 ACL a directory write would fold into READDIR. In dacl mode it
// must be nil -- no dacl-legal spec can produce a folding rule (folding needs
// an explicit sacl: key, which CheckDACLMode refuses), so the refusal cannot
// be observed through a folded write and is asserted on the selector itself:
// removing the dacl case from dirACLSelector fails this test even though no
// run behavior changes for a plain acl: spec.
func TestDACLModeFoldSelectorNil(t *testing.T) {
	root := handoffTree(t)
	_, s := writeSpec(t, daclSpec)
	if sel := dirACLSelector(Config{Spec: s, Apply: true, ACLAttribute: "dacl"}, root); sel != nil {
		t.Fatal("dacl mode still returns a fold selector")
	}

	// In acl mode a folding rule -- acl: plus an explicit sacl: key, so
	// PreserveSACL is false -- selects and returns the rule's encoded bytes
	// for a directory inside the root. (A plain acl: rule preserves audit
	// ACEs and folds nothing; this is the shape the dacl case above must
	// keep out.)
	foldingSpec := "protocol: nfsv4\ndefault:\n  acl:\n    - \"A::OWNER@:rwaDxtTnNcCy\"\n  sacl: []\n"
	_, s = writeSpec(t, foldingSpec)
	sel := dirACLSelector(Config{Spec: s, Apply: true}, root)
	if sel == nil {
		t.Fatal("acl mode lost its fold selector")
	}
	if got := sel(root); len(got) == 0 {
		t.Error("acl-mode fold selector returned no bytes for the root directory")
	}

	// The other nil cases stay nil.
	for name, cfg := range map[string]Config{
		"dry run":   {Spec: s, Apply: false, DryRun: true},
		"compare":   {Spec: s, Apply: true, Compare: true},
		"set-owner": {Spec: s, Apply: true, SetOwner: true},
	} {
		if dirACLSelector(cfg, root) != nil {
			t.Errorf("%s: fold selector is not nil", name)
		}
	}
}

// TestDACLRefusedWhenServerLacksACLRead: dacl mode reads each object's acl
// attribute before writing it, to refuse an object that carries audit ACEs
// (a dacl write would remove them). A server that does not report the acl
// attribute makes that check impossible, so the whole run is refused after
// the connection, before any write.
func TestDACLRefusedWhenServerLacksACLRead(t *testing.T) {
	fake := &fakeDACLTransport{supportsDACL: true, lacksACLRead: true}
	stderr, err := runForDACL(t, Config{Apply: true, ACLAttribute: "dacl"}, fake, daclSpec)
	if err == nil {
		t.Fatal("server without the acl attribute was accepted in dacl mode")
	}
	if !strings.Contains(stderr, "does not report the acl attribute") ||
		!strings.Contains(stderr, "audit entries cannot be checked") {
		t.Errorf("unexpected refusal:\n%s", stderr)
	}
	if _, _, _, _, setDACLs, _ := fake.counts(); setDACLs != 0 {
		t.Errorf("refused run wrote %d SetDACLs, want 0", setDACLs)
	}
}

// TestDACLRealApplyRunsAuditBypassProofFirst: a real (non-dry-run) dacl apply
// reads each object's acl attribute (12) to check for audit ACEs, and bit 12
// only proves the attribute exists, not that this identity's read comes back
// unfiltered -- an unprivileged read can be served without the audit entries,
// which would pass the check and then lose them to the write. So the run
// proves the audit bypass on a disposable probe before any live read or
// write: exactly one proof call, and zero SetDACL writes behind it.
func TestDACLRealApplyRunsAuditBypassProofFirst(t *testing.T) {
	fake := &fakeDACLTransport{supportsDACL: true}
	spy := spyAuditProof(t, fake)
	stderr, err := runForDACL(t, Config{Apply: true, ACLAttribute: "dacl"}, fake, daclSpec)
	if err != nil {
		t.Fatalf("dacl apply: %v\n%s", err, stderr)
	}
	if got := spy.count(); got != 1 {
		t.Fatalf("real dacl apply ran the audit-bypass proof %d times, want 1\n%s", got, stderr)
	}
	if got := spy.writesAt(0); got != 0 {
		t.Errorf("the proof ran after %d SetDACL writes, want 0 -- it must come before any live write", got)
	}
	if _, _, _, _, setDACLs, _ := fake.counts(); setDACLs == 0 {
		t.Error("the run wrote nothing through SetDACL, so the proof's place proves nothing")
	}
}

// TestDACLAuditBypassProofFailureRefusesRun: the proof is a gate, not a
// warning. A real dacl apply whose audit-bypass proof fails is refused before
// any live read or write -- zero GetACL audit-check reads and zero SetDACL
// writes -- because on an identity the array filters, the check would pass
// empty and the writes would strip audit entries it never saw.
func TestDACLAuditBypassProofFailureRefusesRun(t *testing.T) {
	fake := &fakeDACLTransport{supportsDACL: true}
	failAuditProof(t)
	stderr, err := runForDACL(t, Config{Apply: true, ACLAttribute: "dacl"}, fake, daclSpec)
	if err == nil {
		t.Fatalf("a failed audit-bypass proof was accepted; the run should be refused\n%s", stderr)
	}
	setACLs, getACLs, getACLBatch, readDirSet, setDACLs, _ := fake.counts()
	if setDACLs != 0 || setACLs != 0 || readDirSet != 0 {
		t.Errorf("refused run wrote: SetDACL %d, SetACL %d, ReadDirSetACL %d, want 0", setDACLs, setACLs, readDirSet)
	}
	if getACLs != 0 || getACLBatch != 0 {
		t.Errorf("refused run read the acl attribute: GetACL %d, GetACLBatch %d, want 0", getACLs, getACLBatch)
	}
}

// TestDACLDryRunRunsNoProof: the proof's probe is a write, and a dry run
// writes nothing anywhere, so a dacl dry run runs no proof -- the guard sits
// under the same !DryRun condition as the acl-mode preflight.
func TestDACLDryRunRunsNoProof(t *testing.T) {
	fake := &fakeDACLTransport{supportsDACL: true}
	spy := spyAuditProof(t, fake)
	stderr, err := runForDACL(t, Config{Apply: true, DryRun: true, ACLAttribute: "dacl"}, fake, daclSpec)
	if err != nil {
		t.Fatalf("dacl dry run: %v\n%s", err, stderr)
	}
	if got := spy.count(); got != 0 {
		t.Errorf("dacl dry run ran the audit-bypass proof %d times, want 0", got)
	}
}
