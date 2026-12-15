// Package fsync provides directory flushes that work on every platform the
// repair engine builds for.
package fsync

// SyncDir fsyncs a directory so entries created in it survive a power loss.
// fsync of a file persists its bytes but not the directory entry that names
// it. It is a var so tests can stub it.
var SyncDir = syncDir
