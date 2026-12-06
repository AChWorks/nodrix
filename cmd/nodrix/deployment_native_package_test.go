package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestNativePackageObservationExactPartialAndAmbiguous(t *testing.T) {
	paths := map[string][]int{
		"/usr/bin/ip":        {0, 1},
		"/usr/bin/ss":        {2},
		"/usr/bin/diverted":  {3},
		"/usr/bin/ambiguous": {4},
		"/usr/bin/partial":   {5},
	}
	raw := "iproute2: /usr/bin/ip\n" +
		"iproute2: /usr/bin/ss\n" +
		"unrelated: /usr/bin/ip-other\n" +
		"local diversion from: /usr/bin/diverted\n" +
		"diverted-package: /usr/bin/diverted\n" +
		"one:amd64, two: /usr/bin/ambiguous\n" +
		"partial: /usr/bin/partial"
	owners, ambiguous := nativePackageOwners(raw, paths)
	if len(owners[0]) != 1 || !owners[0]["iproute2"] || !owners[1]["iproute2"] ||
		!owners[2]["iproute2"] || !ambiguous[3] || len(owners[4]) != 2 || len(owners[5]) != 0 {
		t.Fatal(owners, ambiguous)
	}
	metadata := nativePackageMetadata("iproute2\t6.15.0-1\tamd64\tinstalled\n"+
		"one:amd64\t1\tamd64\tinstalled\n"+
		"one:amd64\t2\tamd64\tinstalled\n"+
		"two\t2\tamd64\tconfig-files\n"+
		"unselected\t3\tamd64\tinstalled\n"+
		"partial\t4\tamd64\tinstalled",
		map[string]bool{"iproute2": true, "one:amd64": true, "two": true, "partial": true})
	if len(metadata) != 2 || metadata["iproute2"].Version != "6.15.0-1" ||
		metadata["two"].State != "config-files" {
		t.Fatal(metadata)
	}
}

// Actual configured native package database. The copied executable is
// deliberately independent of the native package database.
func TestInstallationNativePackageEvidence(t *testing.T) {
	name := os.Getenv("NODRIX_TEST_INSTALL_IP_PACKAGE")
	if name == "" {
		t.Skip("select an actual native package for opt-in qualification")
	}
	ip, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(ip)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	copy := filepath.Join(dir, "private-ip")
	if err = os.WriteFile(copy, raw, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "ip-alias")
	if err = os.Symlink(ip, alias); err != nil {
		t.Fatal(err)
	}
	var r installationComponents
	r.executable("native", ip, "")
	r.executable("alias", alias, "")
	r.executable("independent", copy, "")
	r.executable("missing", filepath.Join(dir, "missing-ip"), "")
	r.observeNativePackages(context.Background())
	for _, c := range r.Checks[:2] {
		if c.Package == nil || c.Package.Manager != "dpkg" || c.Package.Name != name ||
			c.Package.State != "installed" || c.Package.Version == "" || c.Package.Architecture == "" {
			t.Fatal("native package ownership unavailable", c)
		}
	}
	if r.Checks[2].Package != nil || r.Checks[2].Action != "reuse_candidate" ||
		r.Checks[3].Package != nil || r.Checks[3].State != "missing" {
		t.Fatal("independent or missing path misclassified", r.Checks)
	}
	t.Log("ACTUAL_NATIVE_PACKAGE_OWNERSHIP_PASS", *r.Checks[0].Package)
}
