package cmdflags

import (
	"errors"
	"fmt"
	"path"
	"strings"
)

// TargetForUserspace canonicalizes TARGET as a server-side path.
//
// It is the single definition of the userspace root guard: cmd/permissionreset
// calls it for --transport=userspace, and internal/repair calls it as its
// whole-server-root guard, so the GUI and the CLI refuse the same roots with
// the same words (docs/design-gui-linear-flow.md section 4: "the GUI calls the
// same code, not a weaker copy").
//
// Lexical only: path.Clean issues no syscall, so nothing here can be answered
// by -- or misled by -- the local filesystem. An absolute path is required rather
// than inferred, because the only thing an Abs could prepend is the local
// working directory, which names nothing on the server.
//
// Containment is NOT enforced here. nfs41.normalizeConfig/pathWithinExport already
// compare the cleaned target against the cleaned export and reject anything outside
// it, and duplicating that comparison would create a second, drifting definition of
// what "inside the export" means. path.Clean and nfs41's own path.Clean agree on
// every absolute slash-separated path (the server's only path form, on every client
// OS), which is what makes handing the result straight to the client safe -- and is
// also what lets walk.Prepass recognise the root it is given as the transport's own
// root and pick up its filehandle.
//
// A target equal to the export root is the ordinary case and is allowed. The bare-/
// refusal survives only in the one shape where it still says something the export
// containment check does not: TARGET / under --export /, the whole-server case. With
// any other export, TARGET / is outside the export and the client refuses it.
// Sentinels for TargetForUserspace's two refusals, exported so an embedding
// caller (internal/repair's GUI guards) can tell them apart with errors.Is
// without string-matching. Their texts are operator-visible contract: the
// joined message stays byte-identical to the words the CLI has always
// printed.
var (
	// ErrTargetNotAbsolute is the "not an absolute server-side path" refusal;
	// TargetForUserspace wraps it with the offending value.
	ErrTargetNotAbsolute = errors.New("TARGET must be an absolute server-side path with --transport=userspace")
	// ErrServerRootExport is the whole-server refusal: TARGET / under export /.
	ErrServerRootExport = errors.New("refusing to operate on the entire server root export (TARGET / with --export /)")
)

func TargetForUserspace(target, export string) (string, error) {
	// A host path (`\x`, `C:\x`, `\\host\share`) never starts with "/", so the
	// absolute-path rule below refuses it. A backslash INSIDE an absolute
	// path is a legal byte in an NFS file name and is passed through.
	if !strings.HasPrefix(target, "/") {
		return "", fmt.Errorf("%w: %q", ErrTargetNotAbsolute, target)
	}
	clean := path.Clean(target)
	// An EMPTY export is "/" to the transport: nfs41.normalizeConfig defaults
	// it there, so the guard must read it the same way or target "/" with an
	// unset --export walks the whole server while this function believes the
	// export names something else. (path.Clean("") is ".", which would never
	// match "/" -- the whole-server refusal would silently not fire.)
	if export == "" {
		export = "/"
	}
	if clean == "/" && path.Clean(export) == "/" {
		return "", ErrServerRootExport
	}
	return clean, nil
}
