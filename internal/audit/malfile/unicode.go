// Invisible Unicode detection: the characters used to hide payloads and
// instructions from human review. Real attacks on record: Trojan Source
// (CVE-2021-42574 bidi, CVE-2021-42694 homoglyph), GlassWorm (payloads
// encoded as variation selectors, 151+ malicious packages across GitHub,
// npm and Open VSX), Unicode tag characters in chat interfaces and MCP
// tool descriptions, zero-width prompt injection in AI config and skill
// files. Pure functions, no I/O.
package malfile

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

type invisClass string

const (
	classBidi   invisClass = "bidi control (Trojan Source, MITRE T1036.002)"
	classZero   invisClass = "zero-width"
	classTag    invisClass = "unicode tag (invisible ASCII channel)"
	classVS     invisClass = "variation selector (GlassWorm payload medium)"
	classFormat invisClass = "invisible format (soft hyphen, CGJ)"
)

type invisHit struct {
	Class  invisClass
	Rune   rune
	Offset int // byte offset in the scanned text
}

// classify returns the invisible class of r, or "" when the rune is ordinary.
func classify(r rune) invisClass {
	switch {
	case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
		return classBidi
	case r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 || r == 0xFEFF:
		return classZero
	case r >= 0xE0000 && r <= 0xE007F:
		return classTag
	case r >= 0xE0100 && r <= 0xE01EF:
		return classVS // no legitimate use documented
	case r >= 0xFE00 && r <= 0xFE0F:
		return classVS // emoji presentation, benign only right after emoji
	case r == 0x00AD || r == 0x034F:
		return classFormat
	}
	return ""
}

// isEmojiish reports whether r can carry an emoji presentation or be joined
// in an emoji sequence: ZWJ between two of these, or a variation selector
// after one, is legitimate text (family emoji, keycaps, skin tones). This is
// the common subset of Unicode's Emoji_Presentation data; a miss costs one
// benign warning, never a finding.
func isEmojiish(r rune) bool {
	switch {
	case r >= 0x1F000:
		return true
	case r >= 0x2600 && r <= 0x27BF:
		return true
	case r >= 0x2B00 && r <= 0x2BFF:
		return true
	case r >= '0' && r <= '9', r == '#', r == '*': // keycap bases
		return true
	case r == 0x00A9 || r == 0x00AE || r == 0x203C || r == 0x2049 || r == 0x2122 || r == 0x2139: // (R)(C)!!TM(i)
		return true
	case r >= 0x2194 && r <= 0x21AA: // arrows with emoji presentation
		return true
	case r >= 0x231A && r <= 0x23FA: // watch, hourglass, media controls
		return true
	case r == 0x24C2 || (r >= 0x25AA && r <= 0x25FE):
		return true
	case r == 0x2934 || r == 0x2935 || r == 0x3030 || r == 0x303D || r == 0x3297 || r == 0x3299:
		return true
	}
	return false
}

// scanInvisible returns every invisible rune with its byte offset. A U+FEFF
// as the very first rune is a byte-order mark, not steganography. ZWJ
// between emoji and presentation selectors right after emoji are not
// reported: family emoji are legitimate text.
func scanInvisible(s string) []invisHit {
	var hits []invisHit
	runes := []rune(s)
	off := 0
	for i, r := range runes {
		if !(i == 0 && r == 0xFEFF) { // leading BOM is benign
			if c := classify(r); c != "" {
				benign := false
				if r == 0x200D { // ZWJ joining two emoji
					if i > 0 && isEmojiish(runes[i-1]) {
						benign = true
					}
					if i+1 < len(runes) && isEmojiish(runes[i+1]) {
						benign = true
					}
				}
				if r >= 0xFE00 && r <= 0xFE0F && i > 0 && isEmojiish(runes[i-1]) {
					benign = true
				}
				if !benign {
					hits = append(hits, invisHit{Class: c, Rune: r, Offset: off})
				}
			}
		}
		off += utf8.RuneLen(r)
	}
	return hits
}

// stripInvisible removes every invisible rune, the view IOC matching needs:
// "ev\u200bal(" must match "eval(".
func stripInvisible(s string) string {
	var b strings.Builder
	for _, r := range s {
		if classify(r) == "" {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// decodeEscapes turns \uXXXX escapes (JS/JSON source) into their runes,
// another view IOC matching needs: payloads hidden behind escapes. Surrogate
// pairs are left as two runes; IOC strings are plain ASCII.
func decodeEscapes(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+6 <= len(s) && s[i+1] == 'u' {
			if v, err := strconv.ParseUint(s[i+2:i+6], 16, 32); err == nil {
				b.WriteRune(rune(v))
				i += 6
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// describe renders one line per distinct class plus the first rune, so a
// warning says exactly what is hiding and where.
func describe(hits []invisHit) string {
	var order []invisClass
	counts := map[invisClass]int{}
	for _, h := range hits {
		if counts[h.Class] == 0 {
			order = append(order, h.Class)
		}
		counts[h.Class]++
	}
	parts := make([]string, len(order))
	for i, c := range order {
		parts[i] = strconv.Itoa(counts[c]) + " " + string(c)
	}
	first := hits[0]
	return strconv.Itoa(len(hits)) + " invisible runes (" + strings.Join(parts, ", ") +
		"), first U+" + strings.ToUpper(strconv.FormatInt(int64(first.Rune), 16)) +
		" at offset " + strconv.Itoa(first.Offset)
}
