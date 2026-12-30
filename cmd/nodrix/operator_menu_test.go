package main

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
)

func TestOperatorMenuRows(t *testing.T) {
	if menuRows("۱۲۳۴۵\nآزمایش", 5) != 3 {
		t.Fatal("count wrapped labels in characters, not bytes")
	}
	rows := []string{"1. a", "2. b", "3. a long option here", "4. d", "5. e"}
	for _, tc := range []struct {
		width, height int
		want          []int
	}{
		{20, 10, []int{0}},
		{20, 9, []int{0, 3}},
		{20, 8, []int{0, 2, 4}},
		{20, 1, []int{0, 1, 2, 3, 4}},
		{0, 10, []int{0}},
		{20, 0, []int{0}},
	} {
		got := menuPages(rows, tc.width, tc.height, "title\nrole", "0. Back", "Select", "1/5 /prev /next")
		if !slices.Equal(got, tc.want) {
			t.Errorf("%dx%d: %v, want %v", tc.width, tc.height, got, tc.want)
		}
	}
}

func TestOperatorLogBack(t *testing.T) {
	for _, input := range []string{"4\n/back\n0\n", "4\n\n/back\n0\n"} {
		var out bytes.Buffer
		err := runOperatorConsole(context.Background(), []string{"-role", "controller", "-plain"}, strings.NewReader(input), &out, true, false)
		if err != nil || strings.Count(out.String(), "Operator console") != 2 || strings.Contains(out.String(), "Enter to return") {
			t.Fatal(err, out.String())
		}
	}
}
