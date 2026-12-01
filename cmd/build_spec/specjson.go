package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/PureStorage-OpenConnect/permissionreset/internal/smbdescriptor"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/spec"
	"github.com/PureStorage-OpenConnect/permissionreset/internal/specjson"
)

// The three GUI-contract modes (docs/build-spec-spec-json.md). Like --smb-plan
// each is a mode of its own: any flag but its own companions, and any
// positional argument, is refused rather than ignored.
const (
	modeSpecJSON     = "spec-json"
	modeFromSpecJSON = "from-spec-json"
	modeFromSMBDesc  = "from-smb-descriptor"
)

// specModes lists the contract modes and the companion flags each accepts.
var specModes = map[string][]string{
	modeSpecJSON:     nil,
	modeFromSpecJSON: nil,
	modeFromSMBDesc:  {"path", "sid-map", "allow-unresolved"},
}

// activeSpecMode returns the contract mode named on the command line, if any.
// Naming two is an error the caller reports.
func activeSpecMode(explicit map[string]bool) (string, []string) {
	var named []string
	for m := range specModes {
		if explicit[m] {
			named = append(named, m)
		}
	}
	sort.Strings(named)
	if len(named) == 0 {
		return "", nil
	}
	return named[0], named
}

// runSpecMode runs one contract mode. Nothing is written to stdout unless the
// whole mode succeeds.
func runSpecMode(mode string, f *buildSpecFlags, explicit map[string]bool, args []string,
	stdin io.Reader, stdout, stderr io.Writer) int {
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "error: "+format+"\n", a...)
		return 1
	}
	allowed := map[string]bool{mode: true}
	for _, c := range specModes[mode] {
		allowed[c] = true
	}
	var others []string
	for name := range explicit {
		if !allowed[name] {
			others = append(others, "--"+name)
		}
	}
	if len(others) > 0 {
		sort.Strings(others)
		return fail("--%s is a mode of its own and cannot be combined with %s", mode, strings.Join(others, ", "))
	}
	if len(args) > 0 {
		return fail("--%s takes no positional arguments, got %d (%s)", mode, len(args), strings.Join(args, " "))
	}

	var out []byte
	var err error
	switch mode {
	case modeSpecJSON:
		out, err = specToJSON(*f.specJSON)
	case modeFromSpecJSON:
		out, err = specFromJSON(*f.fromSpecJSON, stdin)
	case modeFromSMBDesc:
		out, err = descriptorFragment(*f.fromSMBDesc, *f.descPath, *f.sidMap, *f.allowUnresolved, stdin)
	}
	if err != nil {
		return fail("%v", err)
	}
	if _, err := stdout.Write(out); err != nil {
		return fail("write stdout: %v", err)
	}
	return 0
}

func readInput(path string, stdin io.Reader) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("needs an input path (or - for stdin)")
	}
	if path == "-" {
		if stdin == nil {
			return nil, fmt.Errorf("stdin is not available")
		}
		return io.ReadAll(stdin)
	}
	return os.ReadFile(path)
}

// specToJSON is --spec-json: the loaded, validated spec as spec-JSON.
func specToJSON(path string) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("--%s needs the path of a permissionreset spec", modeSpecJSON)
	}
	s, err := spec.Load(path)
	if err != nil {
		return nil, err
	}
	return specjson.FromSpec(s).Marshal()
}

// specFromJSON is --from-spec-json: spec-JSON to canonical YAML that loads.
func specFromJSON(path string, stdin io.Reader) ([]byte, error) {
	data, err := readInput(path, stdin)
	if err != nil {
		return nil, fmt.Errorf("--%s: %w", modeFromSpecJSON, err)
	}
	d, err := specjson.Parse(data)
	if err != nil {
		return nil, err
	}
	y, _, err := specjson.YAML(d, path)
	return y, err
}

// descriptorFragment is --from-smb-descriptor.
func descriptorFragment(path, pick, sidMapPath string, allowUnresolved bool, stdin io.Reader) ([]byte, error) {
	data, err := readInput(path, stdin)
	if err != nil {
		return nil, fmt.Errorf("--%s: %w", modeFromSMBDesc, err)
	}
	var m map[string]string
	if sidMapPath != "" {
		if m, err = loadSIDMap(sidMapPath); err != nil {
			return nil, err
		}
	}
	d, form, objPath, err := smbdescriptor.Load(data, pick)
	if err != nil {
		return nil, err
	}
	frag := smbdescriptor.Build(d, form, objPath, smbdescriptor.Options{SIDMap: m})
	if !frag.Complete && !allowUnresolved {
		return nil, fmt.Errorf("the descriptor cannot be turned into a complete spec fragment (%s); name the SIDs with --sid-map, "+
			"or pass --allow-unresolved to print the entries with perms null", frag.Problems())
	}
	return frag.Marshal()
}

// loadSIDMap reads {"S-1-5-...": "name@domain"}. Anything else is refused: a
// map that silently dropped an entry would turn a named account into an error
// (or, worse, hide one).
func loadSIDMap(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("--sid-map: %w", err)
	}
	var m map[string]string
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("--sid-map %s: want a JSON object of SID to principal: %w", path, err)
	}
	for sid, p := range m {
		if !strings.HasPrefix(sid, "S-1-") {
			return nil, fmt.Errorf("--sid-map %s: key %q is not an S-1-... SID", path, sid)
		}
		if strings.TrimSpace(p) == "" {
			return nil, fmt.Errorf("--sid-map %s: SID %s has an empty principal", path, sid)
		}
	}
	return m, nil
}
