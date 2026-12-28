package speccapture

import "github.com/PureStorage-OpenConnect/permissionreset/internal/transport"

// SetCaptureProofDomainForTest substitutes Capture's established proof domain
// and returns a restore function. It exists only in the test binary so the
// external tests can exercise the exemplar fence independently of domain proof.
func SetCaptureProofDomainForTest(fn func(Reader, transport.Attr, uint64) (ProofDomain, error)) func() {
	old := captureProofDomainFor
	captureProofDomainFor = fn
	return func() { captureProofDomainFor = old }
}
