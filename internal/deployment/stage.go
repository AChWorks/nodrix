// Package deployment implements local deployment preparation. Acquisition
// authenticity, trust enrollment, selection, activation and rollback policy
// remain separate. No code here launches an executable or changes a service.
package deployment

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Member is byte identity supplied by the caller from independently
// authenticated release material (or an explicit verified local selection).
// It is not an artifact manifest parser, signature or release trust receipt.
type Member struct {
	Name string `json:"name"`
	artifact.Identity
	Executable bool `json:"executable,omitempty"`
}

type Selection struct {
	Component string   `json:"component"`
	Version   string   `json:"version"`
	Members   []Member `json:"members"`
}

type Staged struct {
	Selection Selection `json:"selection"`
	Directory string    `json:"directory"`
	Published bool      `json:"published"`
	// Publication is distinct from durability and actual activation.
	Durable bool `json:"durable"`
}

func validMemberName(s string) bool {
	return s != "" && s != "." && s != ".." && filepath.Base(s) == s && !strings.ContainsRune(s, 0)
}
func (s Selection) validate() error {
	if s.Component == "" || s.Version == "" || len(s.Members) == 0 {
		return errors.New("explicit component, version and selected members required")
	}
	seen := make(map[string]bool, len(s.Members))
	for _, m := range s.Members {
		if !validMemberName(m.Name) || seen[m.Name] || m.Bytes < 0 || m.Executable && m.Bytes == 0 || !protocol.ValidDigest(m.SHA256) {
			return errors.New("invalid or duplicate selected artifact member")
		}
		seen[m.Name] = true
	}
	return nil
}

// Stage prepares exact selected bytes in an invocation-owned private
// directory, then atomically publishes it without replacing anything.
// Sources are independently supplied absolute local paths, never derived
// from an archive/manifest or network URL. Existing symlinked source paths
// may be reused; only opened regular file bytes can satisfy the digest.
// The trusted caller owns the destination parent, not arbitrary host paths.
func Stage(ctx context.Context, destination string, s Selection, sources map[string]string) (Staged, error) {
	var out Staged
	if err := s.validate(); err != nil {
		return out, diagnostic.Known("deployment.selection", "validation", err)
	}
	if !filepath.IsAbs(destination) || len(sources) != len(s.Members) {
		return out, diagnostic.Known("deployment.selection", "validation", errors.New("explicit absolute destination and exact local source selection required"))
	}
	for _, m := range s.Members {
		if !filepath.IsAbs(sources[m.Name]) {
			return out, diagnostic.Known("deployment.selection", "validation", errors.New("each selected member requires an absolute local source"))
		}
	}
	destination = filepath.Clean(destination)
	s.Members = slices.Clone(s.Members)
	published, err := privatefs.Publish(ctx, destination, "deployment.stage", ".nodrix-artifact-", func(root *os.Root, _ string) error {
		info, err := root.Stat(".")
		if err != nil {
			return diagnostic.Wrap("deployment.stage_directory", err)
		}
		if !privateOwned(info, true) || info.Mode().Perm() != 0700 {
			return diagnostic.Known("deployment.stage_directory", "integrity", errors.New("private stage directory permissions do not support selected use"))
		}
		for _, m := range s.Members {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := stageMember(ctx, root, m, sources[m.Name]); err != nil {
				return err
			}
		}
		return nil
	})
	if !published {
		return out, err
	}
	return Staged{Selection: s, Directory: destination, Published: true, Durable: err == nil}, err
}

// sourceFailure marks a failure attributable to the selected input rather
// than the destination. It is used only to decide whether another already
// accepted source can be tried; it does not loosen byte verification.
type sourceFailure struct{ error }

func (e sourceFailure) Unwrap() error { return e.error }

func sourceOnly(err error) bool {
	if err == nil {
		return false
	}
	switch e := err.(type) {
	case sourceFailure:
		return true
	case interface{ Unwrap() []error }:
		children := e.Unwrap()
		if len(children) == 0 {
			return false
		}
		for _, child := range children {
			if !sourceOnly(child) {
				return false
			}
		}
		return true
	default:
		return sourceOnly(errors.Unwrap(err))
	}
}

type selectedReader struct{ io.Reader }

func (r selectedReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		err = sourceFailure{diagnostic.Wrap("deployment.read_source", err)}
	}
	return n, err
}

// One opened regular-file source boundary for both local staging and
// verified exports. A selected symlink can resolve to the exact file.
func withSelectedLocalMember(m Member, path string, use func(io.Reader) error) error {
	source, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return sourceFailure{diagnostic.Wrap("deployment.open_source", err)}
	}
	defer source.Close()
	st, err := source.Stat()
	if err != nil {
		return sourceFailure{diagnostic.Wrap("deployment.source_metadata", err)}
	}
	if !st.Mode().IsRegular() || st.Size() != m.Bytes {
		return sourceFailure{diagnostic.Known("deployment.source_metadata", "integrity", errors.New("selected source is not a regular file of the expected length"))}
	}
	return use(source)
}

// CopyVerifiedLocalMember streams the exact independently selected
// file to a caller-owned unpublished destination. The caller must discard
// an incomplete or mismatching destination. No installation or execution.
func CopyVerifiedLocalMember(ctx context.Context, w io.Writer, m Member, path string) error {
	if !validMemberName(m.Name) || !validVersion(m.Identity) || !filepath.IsAbs(path) || w == nil {
		return diagnostic.Known("deployment.selection", "validation", errors.New("select an absolute source and exact artifact identity"))
	}
	return withSelectedLocalMember(m, path, func(source io.Reader) error {
		return copyVerifiedMember(ctx, w, m, source)
	})
}

func stageMember(ctx context.Context, root *os.Root, m Member, path string) error {
	return withSelectedLocalMember(m, path, func(source io.Reader) error {
		return stageVerifiedMember(ctx, root, m, source)
	})
}

// Both local and remote acquisition stream through this exact no-overwrite
// verification boundary. An authenticated length bounds only the selected
// object's bytes, not the permitted size of any other artifact.
func copyVerifiedMember(ctx context.Context, w io.Writer, m Member, input io.Reader) error {
	source := selectedReader{input}
	observed, err := artifact.Copy(ctx, w, io.LimitReader(source, m.Bytes))
	if err != nil {
		return err
	}
	if observed != m.Identity {
		return sourceFailure{diagnostic.Known("deployment.verify_member", "integrity", errors.New("selected member length or digest differs"))}
	}
	var extra [1]byte
	// ReadFull tolerates a Reader's transient zero-byte read.
	n, err := io.ReadFull(source, extra[:])
	if n != 0 {
		return sourceFailure{diagnostic.Known("deployment.verify_member", "integrity", errors.New("selected source contains trailing bytes"))}
	}
	if !errors.Is(err, io.EOF) {
		return diagnostic.Wrap("deployment.read_source_end", err)
	}
	return ctx.Err()
}

func stageVerifiedMember(ctx context.Context, root *os.Root, m Member, input io.Reader) error {
	mode := os.FileMode(0600)
	if m.Executable {
		mode = 0700
	}
	err := privatefs.WriteFile(root, m.Name, mode, func(w io.Writer) error {
		return copyVerifiedMember(ctx, w, m, input)
	})
	if err != nil {
		return diagnostic.Wrap("deployment.stage_member", err)
	}
	st, err := root.Lstat(m.Name)
	if err != nil {
		return diagnostic.Wrap("deployment.stage_metadata", err)
	}
	if !privateOwned(st, false) || st.Mode().Perm() != mode {
		return diagnostic.Known("deployment.stage_metadata", "integrity", errors.New("staged file permissions do not support selected use"))
	}
	return nil
}

// InspectStage reopens the selected private directory, verifies its exact
// file inventory and bytes against the independently retained selection.
// It is read-only and never promotes a stage receipt into authorization.
func InspectStage(ctx context.Context, directory string, s Selection) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.validate(); err != nil {
		return diagnostic.Known("deployment.selection", "validation", err)
	}
	if !filepath.IsAbs(directory) {
		return diagnostic.Known("deployment.selection", "validation", errors.New("explicit absolute stage directory required"))
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return diagnostic.Wrap("deployment.open_stage", err)
	}
	defer root.Close()
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	dirInfo, err := d.Stat()
	if err != nil {
		d.Close()
		return err
	}
	if !privateOwned(dirInfo, true) {
		d.Close()
		return diagnostic.Known("deployment.stage_directory", "integrity", errors.New("stage is not a private owned directory"))
	}
	entries, err := d.ReadDir(-1)
	closeErr := d.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	if len(entries) != len(s.Members) {
		return diagnostic.Known("deployment.stage_inventory", "integrity", errors.New("stage member inventory differs"))
	}
	for _, m := range s.Members {
		f, err := root.OpenFile(m.Name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return diagnostic.Wrap("deployment.open_member", err)
		}
		st, err := f.Stat()
		if err == nil {
			if !privateOwned(st, false) || st.Size() != m.Bytes || (st.Mode().Perm()&0100 != 0) != m.Executable {
				err = diagnostic.Known("deployment.member_metadata", "integrity", errors.New("staged member identity or mode differs"))
			}
		}
		if err == nil {
			var observed artifact.Identity
			observed, err = artifact.Hash(ctx, f)
			if err == nil && observed != m.Identity {
				err = diagnostic.Known("deployment.verify_member", "integrity", errors.New("staged member length or digest differs"))
			}
		}
		if err == nil {
			now, statErr := root.Lstat(m.Name)
			if statErr != nil {
				err = statErr
			} else if !sameObservation(st, now) {
				err = diagnostic.Known("deployment.verify_member", "integrity", errors.New("staged member changed during observation"))
			}
		}
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
	}
	now, err := os.Stat(directory)
	if err != nil {
		return diagnostic.Wrap("deployment.stage_directory", err)
	}
	if !sameObservation(dirInfo, now) {
		return diagnostic.Known("deployment.stage_inventory", "integrity", errors.New("stage directory changed during observation"))
	}
	return ctx.Err()
}
func privateOwned(st os.FileInfo, dir bool) bool {
	x, ok := st.Sys().(*syscall.Stat_t)
	return ok && x.Uid == uint32(os.Geteuid()) && st.Mode().Perm()&0077 == 0 && (dir && st.IsDir() || !dir && st.Mode().IsRegular())
}
