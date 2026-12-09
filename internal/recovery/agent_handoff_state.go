package recovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Version 2 describes a local private sidecar, not an engine archive.
// Preserve its directory shape, including incomplete transactions,
// without following paths recorded in its contents or reconstructing secrets.
func validateAgentHandoffManifest(m AgentStateManifest, sqliteCount int) error {
	bad := func() error { return invalid("agent_state.handoff", "invalid local handoff inventory") }
	dirs := m.LocalHandoffDirectories
	files := m.Components[sqliteCount:]
	if m.Version == 1 {
		if len(dirs) != 0 || len(files) != 0 {
			return bad()
		}
		return nil
	}
	if len(dirs) == 0 || dirs[0] != AgentHandoffMember {
		return bad()
	}
	seen := map[string]bool{AgentHandoffMember: true}
	for i, name := range dirs[1:] {
		if !fs.ValidPath(name) || !strings.HasPrefix(name, AgentHandoffMember+"/") ||
			name <= dirs[i] || !seen[path.Dir(name)] {
			return bad()
		}
		seen[name] = true
	}
	for i, c := range files {
		if !fs.ValidPath(c.Name) || !strings.HasPrefix(c.Name, AgentHandoffMember+"/") ||
			!seen[path.Dir(c.Name)] || seen[c.Name] || c.SchemaVersion != 0 ||
			!protocol.ValidDigest(c.SHA256) || (i > 0 && c.Name <= files[i-1].Name) {
			return bad()
		}
	}
	return nil
}

type localHandoffSnapshot struct {
	root        *os.Root
	dirs, files []string
}

func privateHandoffEntry(info fs.FileInfo) bool {
	owner, ok := info.Sys().(*syscall.Stat_t)
	return ok && owner.Uid == uint32(os.Geteuid()) && info.Mode().Perm()&0077 == 0
}

// Inventory stable directories without following symlinks or special files.
// Only live state must satisfy the Agent's runtime private ownership;
// an explicitly selected restore archive may have a different owner.
func handoffInventory(ctx context.Context, root *os.Root, start string, live bool) (dirs, files []string, err error) {
	info, err := root.Lstat(start)
	if err != nil {
		return nil, nil, err
	}
	if !info.IsDir() {
		return nil, nil, invalid("agent_state.handoff", "expected a real handoff directory")
	}
	err = fs.WalkDir(root.FS(), start, func(name string, entry fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if live && !privateHandoffEntry(info) {
			return invalid("agent_state.handoff", "source handoff entry is not privately owned")
		}
		if start == "." {
			name = path.Join(AgentHandoffMember, name)
		}
		if info.IsDir() {
			dirs = append(dirs, name)
		} else if info.Mode().IsRegular() && name != AgentHandoffMember {
			files = append(files, name)
		} else {
			return invalid("agent_state.handoff", "expected regular private handoff files and directories")
		}
		return nil
	})
	sort.Strings(dirs)
	sort.Strings(files)
	return dirs, files, diagnostic.Wrap("recovery.agent_state.handoff_inventory", err)
}

// The caller holds the existing native offline locks throughout capture.
func openLocalHandoffSnapshot(ctx context.Context, source, destination string) (*localHandoffSnapshot, error) {
	if source == "" {
		return nil, nil
	}
	info, err := os.Lstat(source)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, diagnostic.Wrap("recovery.agent_state.handoff_source", err)
	}
	if !info.IsDir() || !privateHandoffEntry(info) {
		return nil, invalid("agent_state.handoff", "expected owned private handoff directory")
	}
	root, err := os.OpenRoot(source)
	if err != nil {
		return nil, diagnostic.Wrap("recovery.agent_state.handoff_source", err)
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		root.Close()
		return nil, invalid("agent_state.handoff", "handoff source identity changed")
	}
	dirs, files, err := handoffInventory(ctx, root, ".", true)
	if err == nil {
		relative := make([]string, len(dirs))
		for i, name := range dirs {
			relative[i] = strings.TrimPrefix(strings.TrimPrefix(name, AgentHandoffMember), "/")
			if relative[i] == "" {
				relative[i] = "."
			}
		}
		err = checkHandoffDestination(root, relative, destination)
	}
	if err != nil {
		root.Close()
		return nil, err
	}
	return &localHandoffSnapshot{root, dirs, files}, nil
}

func checkHandoffDestination(root *os.Root, dirs []string, destination string) error {
	if len(dirs) == 0 {
		return nil
	}
	abs, err := filepath.Abs(destination)
	if err != nil {
		return err
	}
	parent, err := os.Stat(filepath.Dir(abs))
	if err != nil {
		return err
	}
	for _, name := range dirs {
		info, err := root.Stat(name)
		if err != nil {
			return err
		}
		if os.SameFile(info, parent) {
			return diagnostic.Known("recovery.agent_state.handoff_destination", "conflict", errors.New("destination is inside the selected handoff state"))
		}
	}
	return nil
}

func makeHandoffDirectories(root *os.Root, dirs []string) error {
	for _, dir := range dirs {
		if err := root.Mkdir(dir, 0700); err != nil {
			return diagnostic.Wrap("recovery.agent_state.handoff_directory", err)
		}
	}
	return nil
}

func syncHandoffDirectories(root *os.Root, dirs []string) error {
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := syncStageDirectory(root, dirs[i]); err != nil {
			return diagnostic.Wrap("recovery.agent_state.handoff_sync", err)
		}
	}
	return nil
}

func (s *localHandoffSnapshot) capture(ctx context.Context, stage *os.Root) ([]AgentStateComponent, error) {
	if err := makeHandoffDirectories(stage, s.dirs); err != nil {
		return nil, err
	}
	var components []AgentStateComponent
	for _, name := range s.files {
		f, err := openRegularStageMember(s.root, strings.TrimPrefix(name, AgentHandoffMember+"/"))
		if err != nil {
			return nil, diagnostic.Wrap("recovery.agent_state.handoff_open", err)
		}
		st, err := f.Stat()
		if err != nil || !privateHandoffEntry(st) {
			f.Close()
			return nil, invalid("agent_state.handoff", "source handoff file is not privately owned")
		}
		digest := sha256.New()
		var n int64
		err = writeStageFile(stage, name, func(w io.Writer) error {
			var e error
			n, e = io.Copy(io.MultiWriter(w, digest), &contextReader{ctx: ctx, reader: f})
			return e
		})
		if err = errors.Join(err, f.Close()); err != nil {
			return nil, diagnostic.Wrap("recovery.agent_state.handoff_copy", err)
		}
		components = append(components, AgentStateComponent{Component: Component{Name: name, Bytes: uint64(n), SHA256: hex.EncodeToString(digest.Sum(nil))}})
	}
	return components, syncHandoffDirectories(stage, s.dirs)
}

func checkAgentHandoffLayout(ctx context.Context, root *os.Root, m AgentStateManifest) error {
	if m.Version == 1 {
		return nil
	}
	dirs, files, err := handoffInventory(ctx, root, AgentHandoffMember, false)
	if err != nil {
		return err
	}
	var expected []string
	for _, c := range m.Components[len(agentStateMembers(m.TelemetryPresent)):] {
		expected = append(expected, c.Name)
	}
	if !slices.Equal(dirs, m.LocalHandoffDirectories) || !slices.Equal(files, expected) {
		return invalid("agent_state.handoff", "local handoff layout differs from manifest")
	}
	return nil
}
