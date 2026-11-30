package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"

	"github.com/rainan16/sandboxai/internal/platform"
	"github.com/rainan16/sandboxai/internal/policy"
)

// cmdAllow shows and edits the saved allowances in the user config.
func cmdAllow(args []string) int {
	args, code, stop := parseArgs("allow", args)
	if stop {
		return code
	}
	path, err := policy.ConfigPath()
	if err != nil {
		return fail(err)
	}
	// Not validated on read: an entry a newer check rejects must stay
	// listable and removable.
	cfg, err := policy.ReadConfig(path)
	if err != nil {
		return fail(err)
	}
	if len(args) == 0 || args[0] == "list" {
		fmt.Println(path)
		if cfg.Len() == 0 {
			fmt.Println("  (empty)")
		}
		for _, kind := range policy.ConfigKinds {
			list, _ := cfg.List(kind)
			for _, v := range *list {
				fmt.Printf("  %-6s %s\n", kind, v)
			}
		}
		if cfg.AllowWebSearch {
			fmt.Println("  web-search")
		}
		if cfg.AllowLocalPorts {
			fmt.Println("  local-ports")
		}
		fmt.Printf("strict mode: %s\n", onOff(cfg.Strict))
		return 0
	}
	remove := args[0] == "rm"
	if remove {
		args = args[1:]
	}
	if len(args) == 1 && (args[0] == "web-search" || args[0] == "local-ports") {
		name, flag, note := args[0], &cfg.AllowWebSearch, " (takes effect in strict mode)"
		if name == "local-ports" {
			if !remove && runtime.GOOS == "linux" {
				// Saved, it would make every run refuse to start (gap P6).
				return fail(errors.New("local ports are not supported on Linux yet: srt gives the sandbox its own localhost, so the host could not open a dev server"))
			}
			flag, note = &cfg.AllowLocalPorts, " (the agent can also reach any service on localhost; off in strict mode)"
			if cfg.Strict {
				note = " (no effect now: strict mode is on and keeps local ports off; `sandboxai strict off` to use it)"
			}
		}
		if *flag == !remove {
			fmt.Printf("%s already %s\n", name, map[bool]string{true: "allowed", false: "not allowed"}[!remove])
			return 0
		}
		*flag = !remove
		if err := cfg.Save(path); err != nil {
			return fail(err)
		}
		if remove {
			fmt.Println("removed " + name)
		} else {
			fmt.Println("added " + name + note)
		}
		return 0
	}
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: sandboxai allow [rm] net|read|write|env|git VALUE... | sandboxai allow [rm] web-search|local-ports")
		return 2
	}
	kind, values := args[0], args[1:]
	list, err := cfg.List(kind)
	if err != nil {
		return fail(err)
	}
	// Normalize and validate every value before changing anything: one bad
	// value (or, for rm, one entry that is not saved) changes nothing.
	normalize := func(v string) string {
		switch kind {
		case "read", "write":
			return absPath(v)
		case "git":
			return policy.NormalizeGitRepo(v)
		case "net":
			return strings.ToLower(v) // domains are case-insensitive
		}
		return v
	}
	// rm matches a saved entry also in its normalized form: an entry saved
	// by hand or an older release ("GitHub.com/o", "/a/b/") stays removable
	// with the value Config.Validate's hint names.
	saved := func(v string) func(string) bool {
		return func(x string) bool { return x == v || normalize(x) == v }
	}
	var norm []string
	for _, v := range values {
		v = normalize(v)
		if !remove {
			if err := validateAllow(kind, v); err != nil {
				return fail(err)
			}
		}
		if !slices.Contains(norm, v) {
			norm = append(norm, v)
		}
	}
	if remove {
		missing := false
		for _, v := range norm {
			if !slices.ContainsFunc(*list, saved(v)) {
				fmt.Fprintf(os.Stderr, "not saved: %s %s\n", kind, v)
				missing = true
			}
		}
		if missing {
			return 1
		}
	}
	var report []string
	changed := false
	for _, v := range norm {
		switch {
		case remove:
			// Report each saved entry as written; a repeated value in
			// another form has nothing left to remove.
			for _, x := range *list {
				if saved(v)(x) {
					report = append(report, "removed "+kind+" "+x)
					changed = true
				}
			}
			*list = slices.DeleteFunc(*list, saved(v))
		case slices.Contains(*list, v):
			report = append(report, "already saved: "+kind+" "+v)
		default:
			*list = append(*list, v)
			report = append(report, "added "+kind+" "+v)
			changed = true
		}
	}
	if changed {
		if err := cfg.Save(path); err != nil {
			return fail(err)
		}
	}
	// Reported only once saved, in argument order.
	for _, line := range report {
		fmt.Println(line)
	}
	if kind == "git" && !remove && changed {
		platform.Warn(os.Stderr, gitCIWarning)
	}
	if (kind == "read" || kind == "write") && !remove {
		// Checked against the built-in deny list; every run names it again.
		wd, _ := os.Getwd()
		pol := policy.Default(wd)
		pol.Workdir, pol.ReadOnly = "", norm
		warnOpenedDenies(os.Stderr, pol.OpenedDenies())
	}
	return 0
}

// warnOpenedDenies names, in red, each grant that opens a deny-list entry.
func warnOpenedDenies(w io.Writer, opened []policy.OpenedDeny) {
	if len(opened) == 0 {
		return
	}
	lines := []string{"these grants open paths the credential deny list hides:"}
	for _, o := range opened {
		lines = append(lines, fmt.Sprintf("%s (deny entry %s)", o.Grant, o.Deny))
	}
	lines = append(lines, "the agent can read them (writes stay blocked); remove the grant unless you meant it")
	platform.Alert(w, lines...)
}

// cmdStrict shows or sets strict mode in the user config.
func cmdStrict(args []string) int {
	args, code, stop := parseArgs("strict", args)
	if stop {
		return code
	}
	path, err := policy.ConfigPath()
	if err != nil {
		return fail(err)
	}
	cfg, err := policy.ReadConfig(path)
	if err != nil {
		return fail(err)
	}
	switch {
	case len(args) == 0:
		fmt.Printf("strict mode: %s\n", onOff(cfg.Strict))
		if cfg.Strict {
			fmt.Println("  " + strictSummary(cfg.AllowWebSearch))
		}
		return 0
	case len(args) == 1 && (args[0] == "on" || args[0] == "off"):
		cfg.Strict = args[0] == "on"
		if err := cfg.Save(path); err != nil {
			return fail(err)
		}
		fmt.Printf("strict mode: %s\n", onOff(cfg.Strict))
		if !cfg.Strict && cfg.AllowLocalPorts && runtime.GOOS == "linux" {
			platform.Warn(os.Stderr, "local ports are saved but not supported on Linux: runs are refused until `sandboxai allow rm local-ports`")
		}
		return 0
	}
	fmt.Fprintln(os.Stderr, "usage: sandboxai strict [on|off]")
	return 2
}

// strictSummary says what strict mode blocks.
func strictSummary(webSearch bool) string {
	if webSearch {
		return "model API web fetch, MCP connector and local ports blocked; web search allowed"
	}
	return "model API web search, web fetch, MCP connector and local ports blocked; `sandboxai allow web-search` re-enables search"
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// validateAllow checks one entry before `sandboxai allow` saves it.
func validateAllow(kind, v string) error {
	switch kind {
	case "net":
		return policy.ValidateDomain(v)
	case "read", "write":
		return policy.ValidatePath(v)
	case "env":
		return policy.ValidateEnv(v)
	case "git":
		return policy.ValidateGitRepo(v)
	}
	return nil
}
