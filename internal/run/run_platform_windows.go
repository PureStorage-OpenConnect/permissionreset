//go:build windows

package run

// restrictedPlatform says whether this build is the restricted platform whose
// refused features platformRefusals turns away (run_platform.go). Windows is:
// the Windows build of the repair engine compiles and vets in CI as a
// cross-compile so a GUI can call Run in-process, but there is no native
// Windows run or qualification, and the features platformRefusals refuses
// there would misbehave at runtime rather than fail cleanly.
const restrictedPlatform = true
