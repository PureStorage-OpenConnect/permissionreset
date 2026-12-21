package main

import (
	"errors"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/transport"
)

// proofRecord records a successful audit-bypass proof for one installed
// session. The proof covers objects under that session's root; probeDir is the
// operator-chosen folder the proof ran in, not a restriction on read paths.
type proofRecord struct {
	gen      uint64
	s        sess
	probeDir string
}

var errNoProof = errors.New("no safe-read proof for this connection: choose a test folder")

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

// ProveReads proves the audit bypass in probeDir and replaces the browse proof
// only after the session call passes. Starting any proof, including one for a
// padded path, immediately removes the previous record and supersedes every
// older probe. The returned proof is discarded: only its binding to this proof
// epoch, session and generation is retained.
func (a *App) ProveReads(probeDir string) (ProofResult, error) {
	a.proofMu.Lock()
	a.proofSeq++
	ticket := a.proofSeq
	a.proof = nil
	a.proofMu.Unlock()

	if probeDir != "" && hasPaddedPathSegment(probeDir) {
		return ProofResult{}, errors.New(paddedPathMessage)
	}

	a.mu.Lock()
	gen := a.connGen.Load()
	s := a.sess
	a.scanMu.Lock()
	closing := a.closing
	a.scanMu.Unlock()
	a.mu.Unlock()
	if closing {
		return ProofResult{}, errAppClosing
	}
	if s == nil {
		return ProofResult{}, errNoSession
	}
	if _, err := s.ProveReads(probeDir); err != nil {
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
			a.proof = &proofRecord{gen: gen, s: s, probeDir: probeDir}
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

// ReadObject reads one object only under the record validated immediately
// before the session call. The same record, session and generation are checked
// again before any bytes are returned: a successful old-session read that
// finishes after a reconnect or replacement proof is therefore discarded.
func (a *App) ReadObject(path string) (ObjectResult, error) {
	a.mu.Lock()
	gen := a.connGen.Load()
	s := a.sess
	a.scanMu.Lock()
	closing := a.closing
	a.scanMu.Unlock()
	a.proofMu.Lock()
	proof := a.proof
	valid := !closing && s != nil && proof != nil && proof.gen == gen && proof.s == s
	a.proofMu.Unlock()
	a.mu.Unlock()
	if !valid {
		return ObjectResult{}, errNoProof
	}

	view, err := s.ReadObject(path)
	if err != nil {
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
	valid = !closing && a.proof == proof && a.sess == proof.s && a.connGen.Load() == proof.gen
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
