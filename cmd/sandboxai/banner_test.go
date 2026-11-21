package main

import (
	"strings"
	"testing"
)

// The coloured span must be exactly the A and I of the art: a changed
// banner must update bannerAIFrom/bannerAITo too.
func TestBannerAISpan(t *testing.T) {
	want := []string{"    _     ___ ", "   / \\   |_ _|", "  / _ \\   | | ", " / ___ \\  | | ", "/_/   \\_\\|___|"}
	lines := strings.Split(banner, "\n")
	for i, w := range want {
		if got := lines[i+1][bannerAIFrom:bannerAITo]; got != w {
			t.Errorf("art row %d: AI span %q, want %q", i+1, got, w)
		}
	}
}

func TestColorBannerLine(t *testing.T) {
	lines := strings.Split(strings.TrimSuffix(banner, "\n"), "\n")
	mark := func(s string) string { return "\x01" + s + "\x02" }
	var out []string
	for i, l := range lines {
		got := colorBannerLine(l, i, len(lines), mark)
		// Without the marks, the line is unchanged.
		if plain := strings.NewReplacer("\x01", "", "\x02", "").Replace(got); plain != l {
			t.Fatalf("line %d changed:\n%q\n%q", i, plain, l)
		}
		out = append(out, got)
	}
	if !strings.HasPrefix(out[0], " \x01+---") || !strings.HasPrefix(out[len(out)-1], " \x01+---") {
		t.Errorf("border lines: %q / %q", out[0], out[len(out)-1])
	}
	if !strings.HasPrefix(out[2], " \x01|\x02") || !strings.HasSuffix(out[2], "\x01|\x02") || !strings.Contains(out[2], "\x01   / \\   |_ _|\x02") {
		t.Errorf("art row: %q", out[2])
	}
	if strings.Count(out[7], "\x01") != 2 {
		t.Errorf("tagline row colours more than the bars: %q", out[7])
	}
}
