//go:build ignore

// Copy into internal/state of a disposable archive of the exact selected
// STL source without the build tag. Use native canonical journal claims;
// the fixture does not create a device, change the host, or assert a reboot.
package state

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/ach1992/simple-tun-link/internal/domain"
)

func TestNODRIXWSSRecoveryFixture(t *testing.T) {
	base := os.Getenv("NODRIX_RECOVERY_FIXTURES")
	if !filepath.IsAbs(base) {
		t.Fatal("select absolute private fixture output")
	}
	_, op := crashJournalStateFixture(t)
	id, err := domain.NewLinkID()
	if err != nil {
		t.Fatal(err)
	}
	op.Intent.ID = id
	op.Resources, err = requiredWSSCrashClaims(op)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "wss-arm")
	if err = os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err = NewFileStore(filepath.Join(root, "state")).Update(context.Background(), func(s *Snapshot) error {
		s.WSSCrashOperations = append(s.WSSCrashOperations, op)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "id"), []byte(id), 0600); err != nil {
		t.Fatal(err)
	}
}
