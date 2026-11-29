//go:build linux

package localapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
func Decode(r *http.Request, v any) error {
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	var x any
	if err := d.Decode(&x); !errors.Is(err, io.EOF) {
		return errors.New("expected one JSON document")
	}
	return nil
}
func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func Error(w http.ResponseWriter, status int, err error) {
	JSON(w, status, map[string]string{"error": err.Error()})
}

// Serve only through a configured, owner-controlled directory. An existing
// socket is removed only after an unsuccessful local connect, never if active
// or if the path is not the socket of this service UID.
func Listen(path string, handler http.Handler, allow func(uint32) bool) (*http.Server, net.Listener, error) {
	if !filepath.IsAbs(path) {
		return nil, nil, errors.New("socket path must be absolute")
	}
	parent := filepath.Dir(path)
	st, err := os.Lstat(parent)
	if err != nil {
		return nil, nil, err
	}
	if !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, nil, errors.New("socket parent must be owned by daemon and not group/world writable")
	}
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return nil, nil, errors.New("foreign socket path")
		}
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
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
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
