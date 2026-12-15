//go:build !windows

package run

// restrictedPlatform says whether this build is the restricted platform whose
// refused features platformRefusals turns away (run_platform.go). Windows is:
// the refused features there are listed in that function and in
// docs/limitations.md. Every other platform runs everything, unchanged.
const restrictedPlatform = false
