package platform

import "testing"

func TestVersionLess(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"2.0.99", "2.1.311", true},
		{"2.1.310", "2.1.311", true},
		{"2.1.311", "2.1.311", false},
		{"2.1.312", "2.1.311", false},
		{"2.10.0", "2.9.0", false},
		{"3", "2.1.311", false},
		// node: need >= 22.12
		{"22.12.0", "22.12", false},
		{"24.10.0", "22.12", false},
		{"22.11.9", "22.12", true},
		{"21.99.0", "22.12", true},
		{"abc", "22.12", true},
	} {
		if got := VersionLess(c.a, c.b); got != c.want {
			t.Errorf("VersionLess(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}
