// Pure parsing and matching for the Node.js runtime advisory feed.
//
// The feed is the project's own security-release posts
// (nodejs.org/en/blog/vulnerability, markdown in the open-source
// nodejs/nodejs.org repo). OSV and GHSA have no ecosystem for the Node
// runtime — this IS the upstream feed. One post names each CVE, its
// severity, the affected release lines (26.x, 24.x, 22.x) and, in its
// downloads section, the release that fixes each line.
package nodejs

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	vers "github.com/devsec-audit/devsec-audit/internal/version"
)

// Advisory is one CVE from one security-release post.
type Advisory struct {
	CVE      string         `json:"cve"`
	Severity string         `json:"severity"` // critical|high|medium|low
	Title    string         `json:"title"`
	Majors   []int          `json:"majors"` // affected release lines: 26, 24, 22
	Fixed    map[int]string `json:"fixed"`  // major -> fixing release, "26.15.0"
	Post     string         `json:"post"`   // slug, for the reference URL
}

var (
	// cveInTitle matches the trailing "(CVE-...) - (severity)" of a post
	// heading. Titles of incomplete-fix advisories mention the PARENT CVE
	// unparenthesized (line 178 of the 2026-12 fixture): only the trailing
	// one counts.
	cveInTitle   = regexp.MustCompile(`\((CVE-\d{4}-\d{4,7})\)\s*-\s*\((critical|high|medium|low)\)`)
	majorMention = regexp.MustCompile(`(\d{1,2})\.x`)
	fixedRelease = regexp.MustCompile(`Node\.js v(\d+)\.(\d+)\.(\d+)`)
)

// Parse extracts the advisories from one post's markdown.
func Parse(md []byte, slug string) []Advisory {
	lines := strings.Split(string(md), "\n")

	// Pass 1: the downloads section names the fixing release per line.
	// Gated to that section on purpose: advisory TITLES mention versions
	// too ("Node.js v26.13.1 PSK ticket...") and must not poison the fix
	// map — the 2026-12 fixture caught exactly that.
	fixed := map[int]string{}
	inDownloads := false
	for _, l := range lines {
		if strings.HasPrefix(l, "#") {
			inDownloads = strings.Contains(strings.ToLower(l), "downloads")
			continue
		}
		if !inDownloads {
			continue
		}
		if m := fixedRelease.FindStringSubmatch(l); m != nil {
			major, _ := strconv.Atoi(m[1])
			v := m[1] + "." + m[2] + "." + m[3]
			if _, seen := fixed[major]; !seen {
				fixed[major] = v
			}
		}
	}

	// Pass 2: each CVE heading opens a section that ends at the next
	// heading; its body states the affected lines ("affects Node.js
	// 26.x, 24.x, and 22.x" / "all users of the 26.x ... release lines").
	var (
		advs []Advisory
		cur  *Advisory
		body *strings.Builder
	)
	flush := func() {
		if cur == nil {
			return
		}
		for _, m := range majorMention.FindAllStringSubmatch(body.String(), -1) {
			major, _ := strconv.Atoi(m[1])
			if major <= 0 || major > 40 {
				continue // not a release line
			}
			dup := false
			for _, x := range cur.Majors {
				if x == major {
					dup = true
					break
				}
			}
			if !dup {
				cur.Majors = append(cur.Majors, major)
			}
		}
		if len(cur.Majors) > 0 {
			sort.Ints(cur.Majors)
			cur.Fixed = fixed
			advs = append(advs, *cur)
		}
		cur, body = nil, nil
	}
	for _, l := range lines {
		if strings.HasPrefix(l, "#") {
			flush()
			title := strings.TrimLeft(l, "# ")
			if loc := cveInTitle.FindStringSubmatchIndex(title); loc != nil {
				clean := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(title[:loc[0]]), "-"))
				cur, body = &Advisory{
					CVE:      title[loc[2]:loc[3]],
					Severity: title[loc[4]:loc[5]],
					Title:    clean,
					Post:     slug,
				}, &strings.Builder{}
			}
			continue
		}
		if body != nil {
			body.WriteString(l)
			body.WriteString("\n")
		}
	}
	flush()
	return advs
}

// Affected reports whether the runtime version falls in an advisory's
// release lines without its fix. A line with no fixing release is EOL:
// always affected, per the posts' own wording.
func (a Advisory) Affected(version string) bool {
	major := vers.Major(version)
	for _, m := range a.Majors {
		if m != major {
			continue
		}
		if fixed, ok := a.Fixed[m]; ok {
			return vers.Less(version, fixed)
		}
		return true
	}
	return false
}

// FixFor returns the fixing release for the version's line, "" when EOL.
func (a Advisory) FixFor(version string) string {
	return a.Fixed[vers.Major(version)]
}

// Collapse merges the same CVE across posts (re-released fixes): the
// highest fixed version per line wins. Output is sorted by CVE.
func Collapse(advs []Advisory) []Advisory {
	by := map[string]*Advisory{}
	for _, a := range advs {
		cur, ok := by[a.CVE]
		if !ok {
			cp := a
			cp.Fixed = map[int]string{}
			for m, f := range a.Fixed {
				cp.Fixed[m] = f
			}
			by[a.CVE] = &cp
			continue
		}
		for m, f := range a.Fixed {
			if old, had := cur.Fixed[m]; !had || vers.Less(old, f) {
				cur.Fixed[m] = f
			}
		}
		for _, m := range a.Majors {
			dup := false
			for _, x := range cur.Majors {
				if x == m {
					dup = true
					break
				}
			}
			if !dup {
				cur.Majors = append(cur.Majors, m)
			}
		}
	}
	out := make([]Advisory, 0, len(by))
	for _, a := range by {
		sort.Ints(a.Majors)
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CVE < out[j].CVE })
	return out
}
