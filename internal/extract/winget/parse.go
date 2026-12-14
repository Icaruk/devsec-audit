//go:build windows

package winget

import (
	"regexp"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// cells splits a row into its columns: winget pads columns with 2+ spaces.
// A name that overflows its column keeps single spaces inside the name cell,
// so it stays one cell instead of shifting the row.
var cells = regexp.MustCompile(`\s{2,}`)

// idShape matches a package identifier: "7zip.7zip", "Microsoft.VCRedist.2008.x64"
// (at least one dot). ARP entries (installed by MSI or the registry) are
// "ARP\User\X64\<name>" and may contain spaces.
var idShape = regexp.MustCompile(`^[\w.+_-]+\.[\w.+_-]+$`)

// isID tells whether a cell is a package identifier. A dotted id must
// contain a letter: a version ("9.0.30729.6161") has the same shape. Ids
// of packages not installed by winget carry a backslash and may contain
// spaces and versions: "ARP\User\X64\Steam App 107410",
// "MSIX\Microsoft.WindowsNotepad_11.2609.11.0_x64__8wekyb3d8bbwe".
func isID(c string) bool {
	return (idShape.MatchString(c) && letters.MatchString(c)) || strings.Contains(c, `\`)
}

// hasDigit tells a version apart from a source name ("winget", "msstore").
var hasDigit = regexp.MustCompile(`\d`)

// letters matches anything with an ASCII letter.
var letters = regexp.MustCompile(`[A-Za-z]`)

// Parse reads `winget list`. The header is localized ("Version" in Spanish,
// etc.) and the columns are not stable, so nothing is matched by position:
// in every row after the header rule, the id is the first cell shaped like a
// package identifier and the version is the cell after it.
func Parse(out []byte) []extract.Package {
	lines := strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n")
	start := 0
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "---") {
			start = i + 1
			break
		}
	}
	var pkgs []extract.Package
	for _, l := range lines[start:] {
		row := strings.TrimRight(l, " \t")
		if strings.TrimSpace(row) == "" {
			continue
		}
		f := cells.Split(row, -1)
		for i := range f {
			f[i] = strings.TrimSpace(f[i])
		}
		id, at := "", -1
		for i, c := range f {
			if isID(c) {
				id, at = c, i
				break
			}
		}
		if at < 0 {
			// A name longer than its column runs into the id: the id is then
			// an id-shaped word inside a cell. It must contain a letter, or
			// the version next to it ("9.0.30729.6161") would qualify too.
			for i, c := range f {
				for _, w := range strings.Fields(c) {
					if at < 0 && isID(w) {
						id, at = w, i
					}
				}
			}
		}
		if at < 0 {
			continue
		}
		v := ""
		if at+1 < len(f) && hasDigit.MatchString(f[at+1]) {
			v = f[at+1]
		}
		pkgs = append(pkgs, extract.Package{Name: id, Version: v, Ecosystem: "winget", Source: "winget"})
	}
	return pkgs
}
