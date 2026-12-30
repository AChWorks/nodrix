package main

import (
	"fmt"
	"os"
	"strconv"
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

func (c *operatorConsole) size() (int, int) {
	if f, ok := c.out.(*os.File); ok && c.full {
		if size, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ); err == nil {
			return int(size.Col), int(size.Row)
		}
	}
	return 0, 0
}

// Each row is one option. A group title shares its first row.
func (c *operatorConsole) menuChoice(page *int, en, fa string, rows []string, back, prompt string) (int, error) {
	count := len(rows)
	for {
		header := c.heading(en, fa)
		starts := []int{0}
		nav := c.tr("/prev Previous   /next Next", "/prev قبلی   /next بعدی")
		width, height := c.size()
		if width > 0 && width < 40 {
			nav = "/prev  /next"
		}
		if width > 0 && height > 0 {
			starts = menuPages(rows, width, height, header, back, prompt, fmt.Sprintf("%d/%d  %s", len(rows), len(rows), nav))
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
		for {
			v, err := c.ask(prompt, prompt, "")
			if err != nil {
				return 0, err
			}
			if v == "/info" {
				c.details()
				if c.full {
					if _, err = c.ask("Enter to return", "برای بازگشت Enter بزنید", ""); err != nil && err != errConsoleBack {
						return 0, err
					}
				}
				break
			}
			if len(starts) > 1 && (v == "/next" || v == "/prev") {
				if v == "/next" {
					*page = min(*page+1, len(starts)-1)
				} else {
					*page = max(*page-1, 0)
				}
				break
			}
			if n, e := consoleNumber(v); e == nil && n >= 0 && n <= count {
				return n, nil
			}
			span := "0–" + strconv.Itoa(count)
			c.warning("Unknown selection. Enter "+span+".", "انتخاب نامعتبر است. شماره "+span+" را وارد کنید.")
		}
	}
}
