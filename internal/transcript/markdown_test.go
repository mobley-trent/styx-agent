package transcript

import "testing"

func TestTrimLinePadding(t *testing.T) {
	const style = "\x1b[38;2;1;2;3m"
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"padding only", "  " + style + " \x1b[m", ""},
		{"trailing padding", "  " + style + "content\x1b[m" + style + " \x1b[m",
			"  " + style + "content" + sgrReset},
		{"no padding", "  plain text", "  plain text"},
		{"hyperlink then padding", "\x1b]8;;https://x\x07link\x1b]8;;\x07 ",
			"\x1b]8;;https://x\x07link" + sgrReset + hyperlinkReset},
		{"st-terminated hyperlink", "\x1b]8;;https://x\x1b\\link ", "\x1b]8;;https://x\x1b\\link" + sgrReset + hyperlinkReset},
	}
	for _, tc := range tests {
		if got := trimLinePadding(tc.in); got != tc.want {
			t.Errorf("%s: trimLinePadding(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}
}
