package scripts

import "testing"

func TestMixed(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want bool
		desc string
	}{
		{"plain", "react", false, ""},
		{"cyrillic a", "reаct", true, "Latin+Cyrillic"}, // U+0430 а
		{"greek o", "sοme-pkg", true, "Latin+Greek"},     // U+03BF ο
		{"only cyrillic", "русский", false, ""},          // legit word, no Latin
		{"only greek", "ελληνικά", false, ""},
		{"han plus latin", "中文package", false, ""},      // CJK text is legitimate
		{"digits and dashes", "pkg-name-1.2", false, ""},
		{"mixed with digits", "reаct-2", true, "Latin+Cyrillic"},
		{"empty", "", false, ""},
	}
	for _, c := range cases {
		got, desc := Mixed(c.in)
		if got != c.want || (got && desc != c.desc) {
			t.Errorf("%s: Mixed(%q) = %v, %q; want %v, %q", c.name, c.in, got, desc, c.want, c.desc)
		}
	}
}
