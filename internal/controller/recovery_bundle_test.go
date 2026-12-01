package controller

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

func TestNativeDumpArchiveMagic(t *testing.T) {
	var dest bytes.Buffer
	w := &customDumpWriter{destination: &dest}
	for _, p := range []string{"PG", "D", "MPcontent", "more"} {
		n, err := w.Write([]byte(p))
		if err != nil || n != len(p) {
			t.Fatal("split native header", err)
		}
	}
	if w.header != len("PGDMP") || dest.String() != "PGDMPcontentmore" {
		t.Fatal("native stream altered")
	}
	invalid := &customDumpWriter{destination: io.Discard}
	if _, err := invalid.Write([]byte("unexpected output")); err == nil {
		t.Fatal("non-native dump admitted")
	}
}

func TestNativeDumpPrivatePasswordFile(t *testing.T) {
	f, err := nativePasswordFile("fixture:user", `fixture:\pass`)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := os.Lstat(f.Name()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("named credential retained")
	}
	st, err := f.Stat()
	if err != nil || st.Mode().Perm() != 0600 || !st.Mode().IsRegular() {
		t.Fatal("unprotected native password file", err)
	}
	raw, err := io.ReadAll(f)
	if err != nil || string(raw) != `*:*:*:fixture\:user:fixture\:\\pass`+"\n" {
		t.Fatal("native password-file escaping failed", err)
	}
	if f, err := nativePasswordFile("fixture", "a\nb"); err == nil || f != nil {
		t.Fatal("unrepresentable native password was silently changed")
	}
}

func TestNativeDumpDiagnosticsAndEnvironment(t *testing.T) {
	t.Setenv("PGPASSWORD", "fixture-only-password")
	t.Setenv("PGHOSTADDR", "127.0.0.2")
	t.Setenv("NODRIX_TEST_SECRET", "fixture-only-secret")
	t.Setenv("PGSSLCERT", "/fixture/cert")
	env := strings.Join(nativeDumpEnv(NativeDumpProfile{ServiceFile: "/fixture/service"}), "\n")
	for _, key := range []string{"PGPASSWORD=", "PGHOSTADDR=", "NODRIX_TEST_SECRET="} {
		if strings.Contains(env, key) {
			t.Fatal("unrelated or secret environment forwarded", key)
		}
	}
	if !strings.Contains(env, "PGSSLCERT=/fixture/cert") || !strings.Contains(env, "PGSERVICEFILE=/fixture/service") {
		t.Fatal("native authentication settings lost")
	}
	// Exercise io.Copy's normal optimized interfaces as well as Write.
	// The diagnostic must not inherit bytes.Buffer.ReadFrom.
	d := new(dumpDiagnostic)
	raw := bytes.Repeat([]byte("x"), 128*1024)
	if n, err := io.Copy(d, bytes.NewReader(raw)); err != nil || n != int64(len(raw)) || d.buffer.Len() != 16*1024 {
		t.Fatal("native diagnostic budget bypassed", err)
	}
	if quotePGValue(`a'b\c`) != `'a\'b\\c'` {
		t.Fatal("libpq identity quoting")
	}
}
