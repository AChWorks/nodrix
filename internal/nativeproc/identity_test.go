package nativeproc

import (
	"os"
	"strings"
	"testing"
)

func TestStartIdentity(t *testing.T) {
	actual, err := Start(os.Getpid())
	if err != nil || actual == "" {
		t.Fatal(actual, err)
	}
	// state is field 3, followed by 18 preceding values and start field 22.
	f := append([]string{"S"}, strings.Fields(strings.Repeat("1 ", 18))...)
	f = append(f, "123456", "9", "10")
	raw := "12 (name with spaces ) and (parentheses)\n) " + strings.Join(f, " ")
	if got, err := parseStart(raw); err != nil || got != "123456" {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"no comm", "12 (cmd) S", strings.Replace(raw, "123456", "bad-start", 1)} {
		if _, err := parseStart(bad); err == nil {
			t.Fatal("invalid process stat accepted")
		}
	}
}
