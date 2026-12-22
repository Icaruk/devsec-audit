// Package scripts detects mixed-script identifiers: the homoglyph
// typosquat shape, where "reаct" carries a Cyrillic а next to Latin
// letters and reads identical to "react" while naming a different
// package. Stdlib Unicode tables only — no confusable-pair database: the
// Latin+Cyrillic and Latin+Greek mixes are the pairs that matter for
// package identifiers, and Han+Latin text is legitimate, never flagged.
package scripts

import "unicode"

var (
	latin    = unicode.Scripts["Latin"]
	cyrillic = unicode.Scripts["Cyrillic"]
	greek    = unicode.Scripts["Greek"]
)

// Mixed reports whether s mixes Latin letters with Cyrillic or Greek
// letters, and names the mix ("Latin+Cyrillic"). Digits and punctuation
// are script-neutral and never count.
func Mixed(s string) (bool, string) {
	var hasLatin, hasCyr, hasGrk bool
	for _, r := range s {
		switch {
		case unicode.Is(latin, r):
			hasLatin = true
		case unicode.Is(cyrillic, r):
			hasCyr = true
		case unicode.Is(greek, r):
			hasGrk = true
		}
	}
	switch {
	case hasLatin && hasCyr:
		return true, "Latin+Cyrillic"
	case hasLatin && hasGrk:
		return true, "Latin+Greek"
	}
	return false, ""
}
