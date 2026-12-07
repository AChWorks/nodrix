//go:build linux

package localapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type peerKey struct{}

func UID(ctx context.Context) (uint32, bool) { v, ok := ctx.Value(peerKey{}).(uint32); return v, ok }
func Actor(ctx context.Context) string {
	uid, ok := UID(ctx)
	if !ok {
		return ""
	}
	return "local-uid:" + strconv.FormatUint(uint64(uid), 10)
}

// BodyReadError distinguishes an actual request transport/envelope error
// from a JSON parser failure. Its message never exposes arbitrary input;
// callers can inspect the exact underlying cause using errors.Is/As.
type BodyReadError struct{ cause error }

func (e *BodyReadError) Error() string { return "request body read failed" }
func (e *BodyReadError) Unwrap() error { return e.cause }

var ErrMultipleDocuments = errors.New("expected one JSON document")

// A JSON decoder can return a complete document before reporting a read
// error that accompanied its last bytes. Keep that real failure rather
// than treating a subsequent EOF as successful validation.
type bodyReader struct {
	io.Reader
	failure *BodyReadError
}

func (r *bodyReader) Read(p []byte) (int, error) {
	if r.failure != nil {
		return 0, r.failure
	}
	n, err := r.Reader.Read(p)
	if err != nil && err != io.EOF {
		r.failure = &BodyReadError{cause: err}
		return n, r.failure
	}
	return n, err
}

func Decode(r *http.Request, v any) error {
	defer r.Body.Close()
	return DecodeDocument(r.Body, v, true)
}

// DecodeDocument validates exactly one JSON document and retains any
// non-EOF read failure, including one returned with the final valid bytes.
// The caller owns the reader lifecycle. Strictness applies to the selected
// typed destination; RawMessage preserves the existing deferred validation.
func DecodeDocument(r io.Reader, v any, strict bool) error {
	body := &bodyReader{Reader: r}
	d := json.NewDecoder(body)
	if strict {
		d.DisallowUnknownFields()
	}
	err := d.Decode(v)
	if body.failure != nil {
		return body.failure
	}
	if err != nil {
		return err
	}
	var x any
	err = d.Decode(&x)
	if body.failure != nil {
		return body.failure
	}
	switch err {
	case io.EOF:
		return nil
	case nil:
		return ErrMultipleDocuments
	default:
		return err
	}
}
func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func Error(w http.ResponseWriter, status int, err error) {
	// Controller errors already carry a correlated diagnostic; give local
	// peer denials and Agent-local errors the same reference without
	// logging potentially sensitive caller input.
	if w.Header().Get(diagnostic.RequestIDHeader) == "" {
		id := diagnostic.NewRequestID()
		w.Header().Set(diagnostic.RequestIDHeader, id)
		slog.Warn("local API request failed", "request_id", id, "status", status)
	}
	JSON(w, status, map[string]string{"error": err.Error()})
}

// SocketPathState describes a passive, point-in-time filesystem check.
// An owned existing socket is not known stale, and an absent path is not
// a reservation or proof of the future daemon's effective permissions.
type SocketPathState string

const (
	SocketAbsent  SocketPathState = "absent"
	SocketOwned   SocketPathState = "owned_socket_present"
	SocketForeign SocketPathState = "foreign_path"
)

// InspectSocketPath applies the same parent/path checks as Listen for the
// independently selected daemon UID. It never dials, binds, removes or
// creates a socket, directory, or other file.
func InspectSocketPath(path string, uid uint32) (SocketPathState, error) {
	if !filepath.IsAbs(path) {
		return "", errors.New("socket path must be absolute")
	}
	parent := filepath.Dir(path)
	st, err := os.Lstat(parent)
	if err != nil {
		return "", err
	}
	if !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uid {
		return "", errors.New("socket parent must be owned by daemon and not group/world writable")
	}
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 || st.Sys().(*syscall.Stat_t).Uid != uid {
			return SocketForeign, nil
		}
		return SocketOwned, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return SocketAbsent, nil
}

// Serve only through a configured, owner-controlled directory. An existing
// socket is removed only after an unsuccessful local connect, never if active
// or if the path is not the socket of this service UID.
func Listen(path string, handler http.Handler, allow func(uint32) bool) (*http.Server, net.Listener, error) {
	state, err := InspectSocketPath(path, uint32(os.Geteuid()))
	if err != nil {
		return nil, nil, err
	}
	if state == SocketForeign {
		return nil, nil, errors.New("foreign socket path")
	}
	if state == SocketOwned {
		conn, e := net.DialTimeout("unix", path, time.Second)
		if e == nil {
			conn.Close()
			return nil, nil, errors.New("socket already in use")
		}
		if !errors.Is(e, syscall.ECONNREFUSED) {
			return nil, nil, fmt.Errorf("cannot establish stale socket: %w", e)
		}
		if err = os.Remove(path); err != nil {
			return nil, nil, err
		}
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, nil, err
	}
	// Filesystem access can be configured via parent ACL/group by the operator;
	// peer UID grant is still checked at every operation.
	if err = os.Chmod(path, 0660); err != nil {
		l.Close()
		return nil, nil, err
	}
	s := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := UID(r.Context())
		if !ok || allow == nil || !allow(u) {
			Error(w, 403, errors.New("local peer not granted"))
			return
		}
		handler.ServeHTTP(w, r)
	}), ConnContext: func(ctx context.Context, c net.Conn) context.Context {
		uc, ok := c.(*net.UnixConn)
		if !ok {
			return ctx
		}
		raw, err := uc.SyscallConn()
		if err != nil {
			return ctx
		}
		var cred *unix.Ucred
		var ce error
		err = raw.Control(func(fd uintptr) { cred, ce = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
		if err != nil || ce != nil || cred == nil {
			return ctx
		}
		return context.WithValue(ctx, peerKey{}, cred.Uid)
	}}
	return s, l, nil
}
