package nativeproc

import (
	"errors"
	"os"
	"testing"
)

func TestVerifyActualInvocationAndCredentials(t *testing.T) {
	pid := os.Getpid()
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	if err := VerifyInvocation(pid, os.Args, uid, gid); err != nil {
		t.Fatal(err)
	}
	other := append(append([]string(nil), os.Args...), "other")
	for _, err := range []error{VerifyInvocation(pid, other, uid, gid), VerifyInvocation(pid, os.Args, uid+1, gid), VerifyInvocation(pid, os.Args, uid, gid+1)} {
		if !errors.Is(err, ErrInvocationMismatch) {
			t.Fatal("foreign invocation or credentials accepted", err)
		}
	}
}
