package main

import (
	"fmt"
	"os"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// Account for wrapped EN/FA labels. Each row is a complete, numbered
// option. Always keep at least one option reachable on a tiny terminal.
func menuRows(text string, width int) int {
	n := 0
	for line := range strings.SplitSeq(text, "\n") {
		n += max(1, (utf8.RuneCountInString(line)+width-1)/width)
	}
	return n
}

func menuPages(rows []string, width, height int, header, back, prompt, navigation string) []int {
	starts := []int{0}
	if width <= 0 || height <= 0 {
		return starts
	}
	available := height - menuRows(header, width) - menuRows(back, width) - menuRows(prompt+": /next", width)
	var total int
	for _, row := range rows {
		total += menuRows(row, width)
	}
	if total <= available {
		return starts
	}
	available -= menuRows(navigation, width)
	used := 0
	for i, row := range rows {
		n := menuRows(row, width)
		if used > 0 && used+n > available {
			starts = append(starts, i)
			used = 0
		}
		used += n
	}
	return starts
}

// Only full-screen terminals page. The caller still handles the original
// absolute option numbers, cancellation and confirmation on every page.
func (c *operatorConsole) menuChoice(page *int, en, fa string, rows []string, back, prompt string) (string, error) {
	for {
		header := c.heading(en, fa)
		starts := []int{0}
		nav := c.tr("/prev Previous   /next Next", "/prev قبلی   /next بعدی")
		if f, ok := c.out.(*os.File); ok && c.full {
			if size, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ); err == nil {
				starts = menuPages(rows, int(size.Col), int(size.Row), header, back, prompt, fmt.Sprintf("%d/%d  %s", len(rows), len(rows), nav))
			}
		}
		*page = min(*page, len(starts)-1)
		end := len(rows)
		if *page+1 < len(starts) {
			end = starts[*page+1]
		}
		for _, row := range rows[starts[*page]:end] {
			fmt.Fprintln(c.out, row)
		}
		if len(starts) > 1 {
			fmt.Fprintf(c.out, "%d/%d  %s\n", *page+1, len(starts), nav)
		}
		fmt.Fprintln(c.out, back)
		v, err := c.ask(prompt, prompt, "")
		if err != nil || len(starts) == 1 {
			return v, err
		}
		switch v {
		case "/next":
			*page = min(*page+1, len(starts)-1)
		case "/prev":
			*page = max(*page-1, 0)
		default:
			return v, nil
		}
	}
}
