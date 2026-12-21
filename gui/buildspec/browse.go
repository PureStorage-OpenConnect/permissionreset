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
// only after the session call passes. Every failure, including a padded path,
// removes the previous record. The returned proof is discarded: only its
// binding to this session and generation is retained.
func (a *App) ProveReads(probeDir string) (ProofResult, error) {
	if probeDir != "" && hasPaddedPathSegment(probeDir) {
		a.dropProof()
		return ProofResult{}, errors.New(paddedPathMessage)
	}

	gen := a.connGen.Load()
	s := a.session()
	if s == nil {
		a.dropProof()
		return ProofResult{}, errNoSession
	}
	if _, err := s.ProveReads(probeDir); err != nil {
		a.dropProof()
		return ProofResult{}, a.handleSessionErr(s, err)
	}

	// Install atomically with the connection check. A reconnect that completed
	// while the proof was under way owns the current session; this older result
	// must not become a proof for it.
	a.mu.Lock()
	current := a.connGen.Load() == gen && a.sess == s
	if current {
		a.proofMu.Lock()
		a.proof = &proofRecord{gen: gen, s: s, probeDir: probeDir}
		a.proofMu.Unlock()
	}
	a.mu.Unlock()
	if !current {
		a.dropProof()
		return ProofResult{}, errNoProof
	}
	return ProofResult{ProbeDir: probeDir, Note: "Safe reads proven."}, nil
}

// ReadObject reads one object only under the record validated immediately
// before the session call. The same record, session and generation are checked
// again before any bytes are returned: a successful old-session read that
// finishes after a reconnect or replacement proof is therefore discarded.
func (a *App) ReadObject(path string) (ObjectResult, error) {
	a.mu.Lock()
	gen := a.connGen.Load()
	s := a.sess
	a.proofMu.Lock()
	proof := a.proof
	valid := s != nil && proof != nil && proof.gen == gen && proof.s == s
	a.proofMu.Unlock()
	a.mu.Unlock()
	if !valid {
		return ObjectResult{}, errNoProof
	}

	view, err := s.ReadObject(path)

	a.mu.Lock()
	a.proofMu.Lock()
	valid = a.proof == proof && a.sess == proof.s && a.connGen.Load() == proof.gen
	a.proofMu.Unlock()
	a.mu.Unlock()
	if !valid {
		return ObjectResult{}, errNoProof
	}
	if err != nil {
		return ObjectResult{}, a.handleSessionErr(s, err)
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
