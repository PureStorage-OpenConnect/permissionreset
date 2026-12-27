package fsync

import "strings"

// longPath returns p in the Windows extended-length form (`\\?\` prefix)
// when p names an absolute Windows path -- drive-qualified (`C:\dir`) or UNC
// (`\\server\share\dir`) -- and p unchanged otherwise.
//
// CreateFile parses a raw path without Go's or the CRT's usual handling: no
// MAX_PATH-260 normalization, and no long-path opt-in unless the process
// manifest asks for it. An absolute path longer than about 248 characters
// then fails ERROR_PATH_NOT_FOUND even though every ordinary API accepts it.
// The `\\?\` prefix skips legacy parsing entirely and takes the path to the
// 32k internal limit, so applying it to every absolute path -- not just the
// long ones -- is the uniform answer: same form for short and long, no
// threshold to get wrong, and the UNC form documented for `\\?\UNC\` re-keys
// the leading `\\server\share` to the same thing CreateFile was already
// resolving.
//
// Prefixing is conditional on form, not length:
//
//   - already prefixed (`\\?\...`) or Win32 device-namespace (`\\.\...`):
//     returned unchanged -- double prefixing is a corrupt path;
//   - drive paths: `\\?\` + p, with forward separators converted (an
//     extended-length path must use backslashes; filepath.Abs output already
//     does, and the conversion keeps the function honest for hand-built
//     inputs);
//   - UNC `\\server\share\...`: `\\?\UNC\` + server\share\...;
//   - anything else (relative, bare drive `C:x`, empty): returned unchanged
//     -- there is no prefix to add correctly, and syncDir's caller has
//     already made its path absolute.
//
// It is a pure string function with no GOOS build tag so its table runs on
// Linux CI; only dirsync_windows.go calls it.
func longPath(p string) string {
	if len(p) >= 4 && (strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\\.\`)) {
		return p
	}
	if strings.HasPrefix(p, `\\`) {
		return `\\?\UNC\` + toBackslash(p[2:])
	}
	if len(p) >= 3 && isLetter(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return `\\?\` + toBackslash(p)
	}
	return p
}

func isLetter(b byte) bool {
	return ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z')
}

func toBackslash(s string) string {
	if !strings.ContainsRune(s, '/') {
		return s
	}
	return strings.ReplaceAll(s, "/", `\`)
}
