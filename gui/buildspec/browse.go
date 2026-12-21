package main

import (
	"errors"
	"fmt"
	"time"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/speccapture"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

const proofMaxAge = 15 * time.Minute

// proofRecord records a successful audit-bypass proof for one installed
// session. The proof covers objects on domain under that session's root;
// probeDir is the operator-chosen folder the proof ran in, not a read-path
// restriction.
type proofRecord struct {
	ticket   uint64
	gen      uint64
	s        sess
	probeDir string
	domain   speccapture.ProofDomain
	provedAt time.Time
}

var errNoProof = errors.New("no safe-read proof for this connection: choose a test folder")

// proveClaimedHook runs between a ProveReads claim and its session call. Nil in
// production; tests use it to complete a connection replacement in that window.
var proveClaimedHook func()

// ProofResult reports the test folder whose proof now authorizes browse reads.
type ProofResult struct {
	ProbeDir string `json:"probeDir"`
	Note     string `json:"note"`
}

// ObjectResult is one object's permission data for the selected-object pane.
type ObjectResult struct {
	Path  string    `json:"path"`
	Kind  string    `json:"kind"` // "dir", "file" or "other"
	Mode  uint32    `json:"mode"`
	Dacl  []string  `json:"dacl"`
	Sacl  []string  `json:"sacl"`
	Owner OwnerInfo `json:"owner"`
}

// dropProof ends browse reads immediately. Connection changes call it in the
// same critical section as their generation bump, so a read can never validate
// a record against a mixture of the old and new connection.
func (a *App) dropProof() {
	a.proofMu.Lock()
	a.proof = nil
	a.proofMu.Unlock()
}

// proofExpired applies the proof's absolute age limit. Neither reads nor
// listings update provedAt, so activity cannot extend the proof's authority.
func (a *App) proofExpired(proof *proofRecord) bool {
	return a.now().Sub(proof.provedAt) >= proofMaxAge
}

// ProveReads proves the audit bypass in probeDir and replaces the browse proof
// only after the session call passes. Starting any proof, including one for a
// padded path, immediately removes the previous record and supersedes every
// older probe. The returned proof is discarded: only its binding to this proof
// epoch, session and generation is retained.
func (a *App) ProveReads(probeDir string) (out ProofResult, retErr error) {
	a.addLog(fmt.Sprintf("proof: start dir=%q", probeDir))
	defer func() {
		result := "passed"
		if retErr != nil {
			result = "failed"
		}
		a.addLog(fmt.Sprintf("proof: %s dir=%q", result, probeDir))
	}()
	// Claim the epoch, bind the connection snapshot and end the old proof in one
	// critical section. A Connect can replace the session only before or after
	// this snapshot, never between the ticket and the session the probe will use.
	a.mu.Lock()
	gen := a.connGen.Load()
	s := a.sess
	a.scanMu.Lock()
	closing := a.closing
	a.scanMu.Unlock()
	a.proofMu.Lock()
	a.proofSeq++
	ticket := a.proofSeq
	a.proof = nil
	a.proofMu.Unlock()
	a.mu.Unlock()
	if proveClaimedHook != nil {
		proveClaimedHook()
	}

	if probeDir != "" && hasPaddedPathSegment(probeDir) {
		return ProofResult{}, errors.New(paddedPathMessage)
	}
	if closing {
		return ProofResult{}, errAppClosing
	}
	if s == nil {
		return ProofResult{}, errNoSession
	}
	_, domain, err := s.ProveReads(probeDir)
	if err != nil {
		a.dropProofForTicket(ticket, gen, s)
		return ProofResult{}, a.handleSessionErr(s, err)
	}

	// Install atomically with the connection, closing and epoch checks. A
	// reconnect, shutdown or newer proof owns the current state; this older
	// result must neither replace nor clear the record that party installed.
	a.mu.Lock()
	a.scanMu.Lock()
	current := !a.closing && a.connGen.Load() == gen && a.sess == s
	a.scanMu.Unlock()
	if current {
		a.proofMu.Lock()
		if a.proofSeq == ticket {
			a.proof = &proofRecord{ticket: ticket, gen: gen, s: s, probeDir: probeDir, domain: domain, provedAt: a.now()}
		} else {
			current = false
		}
		a.proofMu.Unlock()
	}
	a.mu.Unlock()
	if !current {
		return ProofResult{}, errNoProof
	}
	return ProofResult{ProbeDir: probeDir, Note: "Safe reads proven."}, nil
}

// dropProofForTicket clears a failed proof only while both its connection and
// proof epoch are still current. A delayed failure must not erase a newer
// session's or newer probe's successful record.
func (a *App) dropProofForTicket(ticket, gen uint64, s sess) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.connGen.Load() != gen || a.sess != s {
		return
	}
	a.proofMu.Lock()
	if a.proofSeq == ticket {
		a.proof = nil
	}
	a.proofMu.Unlock()
}

// dropProofForSession clears a proof only while the connection that failed
// still owns the app. A delayed capture failure cannot erase a replacement
// connection's proof.
func (a *App) dropProofForSession(gen uint64, s sess) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.connGen.Load() != gen || a.sess != s {
		return
	}
	a.proofMu.Lock()
	a.proof = nil
	a.proofMu.Unlock()
}

// dropProofForCapture runs under the session lock during a failed capture
// proof. A connection replacement always bumps connGen, so matching that
// generation also proves the captured session is still installed. The proof
// record check prevents this capture from clearing another session's record.
// Only proofMu is taken: the lock order here is session lock -> proofMu.
func (a *App) dropProofForCapture(gen uint64, s sess) {
	a.proofMu.Lock()
	defer a.proofMu.Unlock()
	if a.connGen.Load() != gen {
		return
	}
	// Revocation supersedes pending installations too: a ProveReads that began
	// before this capture failed must not publish its success afterwards.
	a.proofSeq++
	if a.proof != nil && a.proof.gen == gen && a.proof.s == s {
		a.proof = nil
	}
}

// readValidatedHook runs after App.ReadObject's initial proof validation and
// before its session call. Nil in production; race tests park revocation here.
var readValidatedHook func()

// ReadObject reads one object only under the record validated immediately
// before the session call. The same record, session and generation are checked
// again before any bytes are returned: a successful old-session read that
// finishes after a reconnect or replacement proof is therefore discarded.
func (a *App) ReadObject(path string) (out ObjectResult, retErr error) {
	defer func() {
		result := "passed"
		if retErr != nil {
			result = "failed"
		}
		a.addLog(fmt.Sprintf("read: path=%q result=%s", path, result))
	}()
	a.mu.Lock()
	gen := a.connGen.Load()
	s := a.sess
	a.scanMu.Lock()
	closing := a.closing
	a.scanMu.Unlock()
	a.proofMu.Lock()
	proof := a.proof
	expired := proof != nil && a.proofExpired(proof)
	if expired {
		a.proof = nil
	}
	valid := !closing && !expired && s != nil && proof != nil && proof.gen == gen && proof.s == s
	a.proofMu.Unlock()
	a.mu.Unlock()
	if !valid {
		return ObjectResult{}, errNoProof
	}
	if readValidatedHook != nil {
		readValidatedHook()
	}

	view, err := s.ReadObject(path, proof.domain, func() error {
		// Session dispatch holds only the session lock. Re-vet the exact record
		// under proofMu alone: taking a.mu or scanMu here would invert the app's
		// established lock order and could deadlock a connection change.
		a.proofMu.Lock()
		defer a.proofMu.Unlock()
		if a.proof != proof || a.connGen.Load() != proof.gen {
			return errNoProof
		}
		if a.proofExpired(proof) {
			a.proof = nil
			return errNoProof
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, speccapture.ErrProofReplaced) {
			a.dropProofForTicket(proof.ticket, proof.gen, s)
			return ObjectResult{}, errNoProof
		}
		if errors.Is(err, speccapture.ErrObjectChanged) {
			return ObjectResult{}, fmt.Errorf("the selected object changed while it was being read; select it again: %w", err)
		}
		// Preserve session-loss handling even when a replacement proof has
		// invalidated the returned bytes: the losing session must still detach
		// and emit session:lost instead of being hidden behind errNoProof.
		return ObjectResult{}, a.handleSessionErr(s, err)
	}

	a.mu.Lock()
	a.scanMu.Lock()
	closing = a.closing
	a.scanMu.Unlock()
	a.proofMu.Lock()
	expired = a.proofExpired(proof)
	valid = !closing && !expired && a.proof == proof && a.sess == proof.s && a.connGen.Load() == proof.gen
	if expired && a.proof == proof {
		a.proof = nil
	}
	a.proofMu.Unlock()
	a.mu.Unlock()
	if !valid {
		return ObjectResult{}, errNoProof
	}

	kind := "other"
	switch view.Kind {
	case transport.KindDirectory:
		kind = "dir"
	case transport.KindRegular:
		kind = "file"
	}
	return ObjectResult{
		Path:  path,
		Kind:  kind,
		Mode:  view.Mode,
		Dacl:  view.DACL,
		Sacl:  view.SACL,
		Owner: toOwnerInfo(view.Owner),
	}, nil
}
