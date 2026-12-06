package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// Package metadata is advisory. It describes the native package database,
// not an assertion that the actual selected file has unmodified package
// bytes or is compatible. Raw/independent binaries remain fully usable.
type nativePackageObservation struct {
	Manager      string `json:"manager"`
	State        string `json:"state"`
	Name         string `json:"name,omitempty"`
	Version      string `json:"version,omitempty"`
	Architecture string `json:"architecture,omitempty"`
}

// Only query selected executable paths, never secret/configuration paths.
// Batch native ownership and package metadata lookups; optional discovery
// does not create a package cache, update metadata, or change the host.
func (r *installationComponents) observeNativePackages(ctx context.Context) {
	if len(r.executables) == 0 || ctx.Err() != nil {
		return
	}
	client, err := exec.LookPath("dpkg-query")
	if err != nil {
		return
	}
	paths := map[string][]int{}
	for _, index := range r.executables {
		check := &r.Checks[index]
		if check.Path == "" || !filepath.IsAbs(check.Path) {
			continue
		}
		// Observe ownership of the resolved executable, not of an
		// alias which might point at a separately installed binary.
		// A native database which lists only an alternate spelling may
		// yield no exact observation; that is not package absence.
		resolved, e := filepath.EvalSymlinks(check.Path)
		if e != nil {
			continue
		}
		paths[resolved] = append(paths[resolved], index)
	}
	if len(paths) == 0 {
		return
	}
	selected := make([]string, 0, len(paths))
	for path := range paths {
		selected = append(selected, path)
	}
	sort.Strings(selected)
	raw := queryNativePackages(ctx, client, append([]string{"-S", "--"}, selected...)...)
	if ctx.Err() != nil {
		return
	}
	// dpkg-query can return an error for one of many requested paths
	// while also returning exact ownership for the others.
	owners, ambiguous := nativePackageOwners(string(raw), paths)
	packages := map[string]bool{}
	for index, names := range owners {
		if !ambiguous[index] && len(names) == 1 {
			for name := range names {
				packages[name] = true
			}
		}
	}
	metadata := map[string]nativePackageObservation{}
	if len(packages) != 0 {
		names := make([]string, 0, len(packages))
		for name := range packages {
			names = append(names, name)
		}
		sort.Strings(names)
		const format = "-f=${binary:Package}\t${Version}\t${Architecture}\t${db:Status-Status}\n"
		raw = queryNativePackages(ctx, client, append([]string{"-W", format, "--"}, names...)...)
		if ctx.Err() != nil {
			return
		}
		metadata = nativePackageMetadata(string(raw), packages)
	}
	for _, index := range r.executables {
		names := owners[index]
		if ambiguous[index] || len(names) > 1 {
			r.Checks[index].Package = &nativePackageObservation{Manager: "dpkg", State: "ambiguous"}
			continue
		}
		for name := range names {
			if observed, ok := metadata[name]; ok {
				r.Checks[index].Package = &observed
			}
		}
	}
}

// Match exact returned paths, not dpkg's search-pattern expansion,
// and do not infer ownership from diversions or ambiguous package lists.
func nativePackageOwners(raw string, paths map[string][]int) (map[int]map[string]bool, map[int]bool) {
	out := map[int]map[string]bool{}
	ambiguous := map[int]bool{}
	lines := strings.Split(raw, "\n")
	for _, line := range lines[:len(lines)-1] {
		name, path, ok := strings.Cut(line, ": ")
		indexes, selected := paths[path]
		if !ok || !selected {
			continue
		}
		for _, candidate := range strings.Split(name, ", ") {
			if !nativePackageName(candidate) {
				// Native diversion messages can accompany an ordinary
				// ownership row. Never promote that path to an exact
				// package observation by silently dropping the diversion.
				for _, index := range indexes {
					ambiguous[index] = true
				}
				continue
			}
			for _, index := range indexes {
				if out[index] == nil {
					out[index] = map[string]bool{}
				}
				out[index][candidate] = true
			}
		}
	}
	return out, ambiguous
}

func nativePackageName(s string) bool {
	// The native database package/architecture identifier is distinct
	// from command options, path patterns and diversion descriptions.
	return s != "" && s[0] >= 'a' && s[0] <= 'z' &&
		!strings.ContainsFunc(s, func(c rune) bool {
			return !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.' || c == ':')
		})
}

func nativePackageMetadata(raw string, selected map[string]bool) map[string]nativePackageObservation {
	out := map[string]nativePackageObservation{}
	ambiguous := map[string]bool{}
	lines := strings.Split(raw, "\n")
	for _, line := range lines[:len(lines)-1] {
		fields := strings.Split(line, "\t")
		if len(fields) != 4 || !selected[fields[0]] || fields[1] == "" || fields[2] == "" {
			continue
		}
		name := fields[0]
		if _, exists := out[name]; exists {
			delete(out, name)
			ambiguous[name] = true
		}
		if !ambiguous[name] {
			out[name] = nativePackageObservation{Manager: "dpkg", State: fields[3], Name: name, Version: fields[1], Architecture: fields[2]}
		}
	}
	return out
}

func queryNativePackages(ctx context.Context, client string, args ...string) []byte {
	cmd := exec.CommandContext(ctx, client, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	raw, _ := cmd.Output()
	return raw
}
