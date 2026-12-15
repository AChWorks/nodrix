package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestManagedDirectoryCreationWithPrivateUmask(t *testing.T) {
	// Do not change the test runner's process-wide umask. The production
	// executable sets it once; reproduce the same boundary in a child.
	if os.Getenv("NODRIX_MANAGED_DIRECTORY_CHILD") != "" {
		syscall.Umask(0077)
		root := os.Getenv("NODRIX_MANAGED_DIRECTORY_CHILD")
		for _, c := range []struct {
			name string
			mode os.FileMode
		}{{"public/child", 0755}, {"private/child", 0700}} {
			path := filepath.Join(root, c.name)
			if err := ensureManagedDirectory(path, c.mode); err != nil {
				t.Fatal(err)
			}
			for _, dir := range []string{path, filepath.Dir(path)} {
				st, err := os.Stat(dir)
				if err != nil || st.Mode().Perm() != c.mode {
					t.Fatalf("%s: want %o; got %v %v", dir, c.mode, st, err)
				}
			}
		}
		// Do not broaden an existing directory or follow a symlink.
		prior := filepath.Join(root, "prior")
		if err := os.Mkdir(prior, 0700); err != nil {
			t.Fatal(err)
		}
		if err := ensureManagedDirectory(prior, 0755); err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(prior)
		if err != nil || st.Mode().Perm() != 0700 {
			t.Fatal(st, err)
		}
		link := filepath.Join(root, "link")
		if err = os.Symlink(prior, link); err != nil {
			t.Fatal(err)
		}
		if err = ensureManagedDirectory(link, 0755); err == nil {
			t.Fatal("symlink accepted")
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestManagedDirectoryCreationWithPrivateUmask$", "-test.count=1")
	cmd.Env = append(os.Environ(), "NODRIX_MANAGED_DIRECTORY_CHILD="+t.TempDir())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func TestManagedNativeAccessSystemd(t *testing.T) {
	if os.Getenv("NODRIX_TEST_MANAGED_ENGINE_ACCESS") != "1" {
		t.Skip("opt-in root native systemd directory-access fixture")
	}
	if os.Geteuid() != 0 {
		t.Fatal("root required for isolated native service access test")
	}
	// No production engine accounts, templates, paths, data, sockets or
	// existing services are touched. PrivateTmp/ProtectHome must not mask
	// the selected isolated fixture path.
	top, err := os.MkdirTemp("/opt", "nodrix-engine-access-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := os.RemoveAll(top); e != nil {
			t.Error(e)
		}
	})
	if err = os.Chmod(top, 0711); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(top, "engines")
	secret := filepath.Join(top, "credentials")
	if err = os.Mkdir(secret, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(secret, "source"), []byte("fixture source"), 0600); err != nil {
		t.Fatal(err)
	}
	type role struct {
		component, account string
		uid, gid           uint32
	}
	roles := []role{{component: "backhaul", account: "daemon"}, {component: "frps", account: "www-data"}, {component: "frpc", account: "nobody"}}
	for i := range roles {
		a, e := user.Lookup(roles[i].account)
		if e != nil {
			t.Fatal(e)
		}
		roles[i].uid, roles[i].gid, e = setupIDs(a)
		if e != nil {
			t.Fatal(e)
		}
		for j := 0; j < i; j++ {
			if roles[i].gid == roles[j].gid {
				t.Fatal("fixture groups are not independent")
			}
		}
	}
	// Run each access check in a genuine non-root systemd unit with the
	// sandbox properties of the native templates. Readability is not
	// inferred from root stat or from mode bits alone.
	seq := 0
	check := func(r role, path string, want bool) {
		t.Helper()
		seq++
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		name := fmt.Sprintf("%s-%d", filepath.Base(top), seq)
		cmd := exec.CommandContext(ctx, "systemd-run", "--quiet", "--wait", "--pipe", "--collect", "--unit="+name,
			fmt.Sprintf("--property=User=%d", r.uid), fmt.Sprintf("--property=Group=%d", r.gid),
			"--property=NoNewPrivileges=true", "--property=ProtectSystem=strict", "--property=ProtectHome=true",
			"--property=PrivateTmp=true", "--property=UMask=0077", "--", "/usr/bin/test", "-r", path)
		out, e := cmd.CombinedOutput()
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
		if want && e != nil {
			t.Fatalf("%s cannot read %s: %v %s", r.component, path, e, out)
		}
		if !want {
			var exit *exec.ExitError
			if !errors.As(e, &exit) || exit.ExitCode() != 1 {
				t.Fatalf("%s unexpected negative readback for %s: %v %s", r.component, path, e, out)
			}
		}
	}
	oldUmask := syscall.Umask(0077)
	defer syscall.Umask(oldUmask)
	for i, r := range roles {
		root := filepath.Join(base, r.component)
		if err = ensureManagedNativeAccess(base, r.component, r.gid, true); err != nil {
			t.Fatal(err)
		}
		instance := filepath.Join(root, "instance")
		if err = os.Mkdir(instance, 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.Chown(instance, 0, int(r.gid)); err != nil {
			t.Fatal(err)
		}
		if err = os.Chmod(instance, 0750); err != nil {
			t.Fatal(err)
		}
		config := filepath.Join(instance, "config")
		payload := []byte("fixture native configuration")
		if err = os.WriteFile(config, payload, 0600); err != nil {
			t.Fatal(err)
		}
		if err = os.Chown(config, 0, int(r.gid)); err != nil {
			t.Fatal(err)
		}
		if err = os.Chmod(config, 0640); err != nil {
			t.Fatal(err)
		}
		before, err := os.Stat(config)
		if err != nil {
			t.Fatal(err)
		}
		check(r, config, true)
		check(roles[(i+1)%len(roles)], config, false)
		check(r, filepath.Join(secret, "source"), false)
		// Reproduce the already-installed defect, then reconcile the
		// retained role without replacing the instance or its material.
		if err = os.Chmod(base, 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.Chown(root, 0, 0); err != nil {
			t.Fatal(err)
		}
		if err = os.Chmod(root, 0700); err != nil {
			t.Fatal(err)
		}
		check(r, config, false)
		if err = ensureManagedNativeAccess(base, r.component, r.gid, false); err != nil {
			t.Fatal(err)
		}
		if err = ensureManagedNativeAccess(base, r.component, r.gid, false); err != nil {
			t.Fatal(err)
		}
		check(r, config, true)
		check(roles[(i+1)%len(roles)], config, false)
		after, err := os.Stat(config)
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(config)
		if err != nil || string(got) != string(payload) || !os.SameFile(before, after) || after.Mode().Perm() != 0640 {
			t.Fatal("existing native config changed", err)
		}
		t.Logf("%s fresh, legacy recovery, reuse and other-account denial PASS", r.component)
	}
	// Ownership/symlink conflicts do not trigger chmod/chown of the
	// selected root or an independently owned sibling.
	foreign := filepath.Join(top, "foreign")
	if err = os.Mkdir(foreign, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.Chown(foreign, int(roles[0].uid), int(roles[0].gid)); err != nil {
		t.Fatal(err)
	}
	foreignBase := filepath.Join(top, "foreign-base")
	if err = os.Mkdir(foreignBase, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(foreign, filepath.Join(foreignBase, "backhaul")); err != nil {
		t.Fatal(err)
	}
	if err = ensureManagedNativeAccess(foreignBase, "backhaul", roles[0].gid, true); err == nil {
		t.Fatal("foreign symlink accepted")
	}
	st, err := os.Stat(foreign)
	if err != nil || st.Mode().Perm() != 0700 || st.Sys().(*syscall.Stat_t).Uid != roles[0].uid {
		t.Fatal("foreign directory changed", st, err)
	}
	st, err = os.Stat(foreignBase)
	if err != nil || st.Mode().Perm() != 0700 {
		t.Fatal("parent changed before role ownership validated", st, err)
	}
}
