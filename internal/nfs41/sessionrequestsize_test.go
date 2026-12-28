package nfs41

import (
	"errors"
	"strings"
	"testing"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// A request this client refuses against the server's own ca_maxrequestsize never
// reaches the wire, which makes it the same kind of fact Conn.Call's admission
// checks report: provably nothing happened on the server. It has to say so,
// because the disposable-probe policy decides whether to warn the operator about
// a leftover directory by asking exactly that question. Without ErrNotSent the
// refusal reads as "sent, outcome unknown", and the run tells the operator to go
// hunt a probe directory that this client never sent the CREATE for.
//
// The sizes below are what this compound set costs on the wire: every COMPOUND
// the client sends while it opens the connection and gates the server fits inside
// 520 bytes (the widest is the gate's GETATTR), and the probe's mkdir -- SEQUENCE,
// PUTFH, CREATE with a 55-character name and its mode attribute, GETFH, plus the
// maximum AUTH_SYS credential the RPC layer permits -- needs 600. A grant between
// the two admits the session and refuses the probe locally, before any byte of it
// is written.
func TestRequestSizeRefusalIsLabelledNotSentAndWarnsAboutNothing(t *testing.T) {
	const grantedRequestSize = uint32(560)
	srv := startFakeServer(t, withMaxFileSize(1<<46), withMaxChannelSizes(grantedRequestSize, 1<<20))
	defer srv.Close()

	var logged, typed []string
	cl := newTestClient(t, srv, Config{
		Connections:   1,
		Export:        "/",
		RetryBudget:   2,
		Log:           func(msg string) { logged = append(logged, msg) },
		ProbeWarnings: func(msg string) { typed = append(typed, msg) },
	})

	createsBefore := srv.CallCount(opCREATE)
	_, _, cleanup, err := cl.ProbeTarget(transport.Ref{})
	if err == nil {
		t.Fatal("ProbeTarget = nil error, want the refusal of a request over the negotiated maximum")
	}
	if cleanup != nil {
		t.Error("cleanup != nil, want nil: the probe never started, so there is nothing to clean up")
	}
	if !strings.Contains(err.Error(), "negotiated request maximum") {
		t.Errorf("error = %v, want the request-size refusal by name: any other failure means these sizes stopped describing this compound set", err)
	}
	if !errors.Is(err, ErrNotSent) {
		t.Errorf("err = %v, want it to carry ErrNotSent: the request was refused before it was handed to the writer", err)
	}
	if requestMayHaveExecuted(err) {
		t.Errorf("requestMayHaveExecuted(%v) = true, want false: a locally refused request cannot have created anything", err)
	}
	if n := srv.CallCount(opCREATE) - createsBefore; n != 0 {
		t.Errorf("CREATE delta = %d, want 0: the probe CREATE never reached the server", n)
	}
	if n := srv.CallCount(opREMOVE); n != 0 {
		t.Errorf("REMOVE count = %d, want 0", n)
	}
	for _, got := range []struct {
		name  string
		lines []string
	}{{"Log", logged}, {"ProbeWarnings", typed}} {
		for _, line := range got.lines {
			if strings.HasPrefix(line, "WARNING:") {
				t.Errorf("%s carries %q, want no leftover warning: nothing was sent, so nothing may have been left behind", got.name, line)
			}
		}
	}
}
