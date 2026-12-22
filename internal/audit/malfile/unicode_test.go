package malfile

import (
	"strings"
	"testing"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		r    rune
		want invisClass
	}{
		{0x202E, classBidi}, // right-to-left override
		{0x2066, classBidi}, // left-to-right isolate
		{0x200B, classZero}, // zero-width space
		{0x200D, classZero}, // zero-width joiner
		{0xFEFF, classZero}, // BOM
		{0xE0041, classTag}, // tag character
		{0xE0101, classVS},  // supplementary variation selector
		{0xFE0F, classVS},   // emoji presentation
		{0x00AD, classFormat},
		{0x034F, classFormat},
		{'a', ""},
		{' ', ""},
		{0x1F600, ""},
	}
	for _, c := range cases {
		if got := classify(c.r); got != c.want {
			t.Errorf("classify(U+%04X) = %q, want %q", c.r, got, c.want)
		}
	}
}

func TestScanInvisible(t *testing.T) {
	cases := []struct {
		name  string
		text  string
		wantN int
	}{
		{"clean", "eval(x)", 0},
		{"hidden call", "ev\u200bal(", 1},
		{"tag chars", "safe \U000E0041\U000E0042 text", 2},
		{"bidi", "if (isAdmin \u202E false)", 1},
		{"variation selector payload", "\U0001F44D\U000E0100\U000E0101\U000E0102", 3},
		{"emoji ZWJ benign", "\U0001F468\u200D\U0001F469\u200D\U0001F467", 0},
		{"emoji presentation benign", "\u2764\uFE0F", 0},
		{"keycap benign", "1\uFE0F\u20E3", 0},
		{"ZWJ without emoji", "ab\u200Dcd", 1},
		{"leading BOM is benign", "\uFEFFvar x = 1", 0},
		{"mid-text BOM is not", "a\uFEFFb", 1},
	}
	for _, c := range cases {
		if got := scanInvisible(c.text); len(got) != c.wantN {
			t.Errorf("%s: scanInvisible found %d hits, want %d", c.name, len(got), c.wantN)
		}
	}
}

func TestStripInvisible(t *testing.T) {
	if got := stripInvisible("ev\u200bal("); got != "eval(" {
		t.Errorf("stripInvisible = %q, want eval(", got)
	}
	if got := stripInvisible("clean"); got != "clean" {
		t.Errorf("stripInvisible = %q, want clean", got)
	}
}

func TestDecodeEscapes(t *testing.T) {
	if got := decodeEscapes(`\u0065val(x)`); got != "eval(x)" {
		t.Errorf("decodeEscapes = %q, want eval(x)", got)
	}
	if got := decodeEscapes(`plain \n text`); got != `plain \n text` {
		t.Errorf("decodeEscapes must leave other escapes alone, got %q", got)
	}
}

func TestHiddenDecoder(t *testing.T) {
	cases := []struct {
		name string
		text string
		want bool
	}{
		{"clean code", "var x = eval(input)", false},
		{"invisible decoder", "var x = ev\u200bal(atob(\"aGk=\"));", true},
		// The escape view: invisible runes present AND the decoder call only
		// readable after \\uXXXX decoding. Escapes without invisibles are
		// ordinary obfuscation: the IOC content rules' territory.
		{"invisible plus escaped decoder", "var x = \"\u200b\"; \\u0065val(y);", true},
		{"escaped decoder alone", `var x = \u0065val(y);`, false},
		{"invisible without decoder", "be\u200bnign text", false},
		{"emoji with decoder", "\U0001F468\u200D\U0001F469 eval(x)", false},
	}
	for _, c := range cases {
		if got := hiddenDecoder(c.text); got != c.want {
			t.Errorf("%s: hiddenDecoder = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestDescribe(t *testing.T) {
	hits := scanInvisible("ev\u200bal(")
	if len(hits) != 1 {
		t.Fatalf("fixture broken")
	}
	got := describe(hits)
	for _, want := range []string{"1 invisible runes", "zero-width", "U+200B", "offset 2"} {
		if !strings.Contains(got, want) {
			t.Errorf("describe = %q, want it to contain %q", got, want)
		}
	}
}
