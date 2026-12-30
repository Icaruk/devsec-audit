package version

import "testing"

func TestLess(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"26.13.0", "26.15.0", true},
		{"26.15.0", "26.15.0", false},
		{"26.15.1", "26.15.0", false},
		{"24.24.0", "26.15.0", true},
		{"1.8.2", "1.10.0", true}, // numeric, never lexicographic
		{"1.8", "1.8.2", true},   // missing fields are zero
		{"v26.13.0", "26.15.0", true},
		{"", "26.15.0", true}, // unparsable flags, never hides
		{"3.39.16", "3.39.16", false},
	}
	for _, c := range cases {
		if got := Less(c.a, c.b); got != c.want {
			t.Errorf("Less(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}
