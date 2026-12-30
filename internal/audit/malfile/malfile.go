// Package malfile flags files dropped by known supply-chain campaigns and
// payloads hidden with invisible Unicode. It walks a bounded set of
// well-known config and persistence roots — never a whole-disk walk — and
// everything is best-effort: an unreadable root is skipped, never a failed
// scan. Campaign IOCs come from public reporting; the invisible-Unicode
// engine is generic (Trojan Source, GlassWorm, MCP tool poisoning).
package malfile

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/devsec-audit/devsec-audit/internal/audit"
	"github.com/devsec-audit/devsec-audit/internal/extract"
	"github.com/devsec-audit/devsec-audit/internal/report"
	"github.com/devsec-audit/devsec-audit/internal/sbom"
	"github.com/devsec-audit/devsec-audit/internal/scripts"
)

func New() audit.Source { return Source{} }

// Source is the malfile audit source. It ignores the SBOM on purpose: these
// findings are about files, not packages.
type Source struct{}

func (Source) Name() string { return "malfile" }

func (Source) Audit(ctx context.Context, _ *sbom.SBOM) (audit.Result, error) {
	return Scan(ctx), nil
}

const (
	maxDepth = 5
	maxSize  = 1 << 20 // content rules never need more than 1 MB
	maxFiles = 20000   // ponytail: hard ceiling; raise if roots grow and it bites
)

// skipDirs are directory names never worth scanning: package caches dwarf
// config trees, and session/log trees (.claude/projects transcripts,
// opencode storage, statsig) are recorded conversations, not executable
// configuration — scanning them produced a wall of emoji false positives
// and zero signal.
var skipDirs = map[string]bool{
	"node_modules": true, ".git": true, "vendor": true, "target": true,
	"dist": true, "build": true, ".cache": true, "Caches": true, "Cache": true,
	"pkg": true, "site-packages": true, "__pycache__": true,
	".gradle": true, ".m2": true, "registry.cd": true,
	"projects": true, "storage": true, "transcripts": true, "subagents": true,
	"tool-results": true, "shell-snapshots": true, "statsig": true,
	"todos": true, "backups": true, "file-history": true,
	"workspaceStorage": true, "logs": true, "sessions": true, "history": true,
}

// Roots returns the directories to walk and the fixed files to read. The
// globs in rules only ever match inside these roots.
func Roots() (dirs, files []string) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, nil
	}
	for _, d := range []string{
		".claude", ".cursor", ".codex", ".windsurf", ".gemini", ".kiro",
		".vscode", ".github", ".config", ".local/share", ".local/bin", ".gem",
	} {
		dirs = append(dirs, filepath.Join(home, d))
	}
	for _, f := range []string{
		".cursorrules", ".windsurfrules", ".aider.conf.yml", ".mcp.json", ".claude.json",
	} {
		files = append(files, filepath.Join(home, f))
	}
	switch runtime.GOOS {
	case "darwin":
		dirs = append(dirs,
			filepath.Join(home, "Library", "LaunchAgents"),
			filepath.Join(home, "Library", "NotificationService"),
			filepath.Join(home, "Library", "Application Support", "Claude"),
			"/Library/LaunchAgents",
			"/Library/LaunchDaemons",
		)
	case "windows":
		dirs = append(dirs, filepath.Join(home, "AppData", "Roaming", "Claude"))
	}
	return dirs, files
}

// decoderRe matches the runtime primitives a hidden payload needs to
// materialize itself. Case-sensitive on purpose: "Function(" is the eval
// equivalent constructor, while "function (" is the most common token in
// any JS file; regexp.exec( is idiomatic so plain exec is out; and
// Buffer.from only counts in its base64 decode form, found on a real
// previewer false positive.
var decoderRe = regexp.MustCompile(`(\beval|\bFunction|\batob)\s*\(|Buffer\.from\s*\([^)]*['"]base64['"]|child_process`)

// Scan walks the roots and the project trees and applies the rules and
// the invisible-Unicode engine. Context cancellation stops between files.
func Scan(ctx context.Context) audit.Result {
	var res audit.Result
	n := 0
	seen := map[string]bool{}
	handle := func(path string, rooted bool) {
		if ctx.Err() != nil || seen[path] || n >= maxFiles {
			return
		}
		seen[path] = true
		n++
		scanFile(path, rooted, &res)
	}

	dirs, files := Roots()
	for _, root := range dirs {
		if ctx.Err() != nil {
			break
		}
		root = filepath.ToSlash(filepath.Clean(root))
		baseDepth := strings.Count(root, "/")
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // unreadable: best-effort
			}
			if d.IsDir() {
				if skipDirs[d.Name()] {
					return fs.SkipDir
				}
				if strings.Count(filepath.ToSlash(p), "/")-baseDepth >= maxDepth {
					return fs.SkipDir
				}
				return nil
			}
			handle(filepath.ToSlash(p), true)
			return nil
		})
	}
	for _, f := range files {
		if ctx.Err() != nil {
			break
		}
		if _, err := os.Stat(f); err == nil {
			handle(filepath.ToSlash(filepath.Clean(f)), true)
		}
	}
	// Project trees: every file a rule names by its exact base name
	// (setup.mjs, fa-solid-400.woff2, .cursorrules, mcp.json...) gets the
	// rules applied wherever it lives, without paying a whole-tree
	// content scan.
	for _, p := range extract.WalkProjectFiles(ctx, ruleFileNames()...) {
		if ctx.Err() != nil {
			break
		}
		handle(filepath.ToSlash(p), false)
	}
	return res
}

// scanFile applies every check to one path. rooted marks the fixed
// well-known roots; project files (found by name anywhere in the home)
// get the rules but only run the invisible-Unicode engine when a rule
// actually matched them — a whole-tree content scan over every project
// file is the noise the first real scan taught us to avoid.
func scanFile(path string, rooted bool, res *audit.Result) {
	if hits := scanInvisible(filepath.Base(path)); len(hits) > 0 {
		res.Warnings = append(res.Warnings, report.Warning{
			Component: path,
			Reason:    "invisible Unicode in file name: " + describe(hits) + " (filename masquerading, MITRE T1036.002)",
		})
	}
	// Homoglyph file names: Latin+Cyrillic/Greek mixes read as something
	// they are not — the visible-confusable cousin of the invisible runes.
	if mix, desc := scripts.Mixed(filepath.Base(path)); mix {
		res.Warnings = append(res.Warnings, report.Warning{
			Component: path,
			Reason:    "mixed-script file name (" + desc + "): homoglyph masquerading",
		})
	}

	st, err := os.Stat(path)
	if err != nil || st.IsDir() || st.Size() > maxSize {
		return
	}

	base := filepath.Base(path)
	var candidates []Rule
	matched := false
	for _, r := range rules {
		if !suffixPreFilter(r.Path, base) {
			continue
		}
		if matchGlob(r.Path, path) {
			matched = true
			if !r.contentRule() {
				res.Findings = append(res.Findings, finding(r, path))
			} else {
				candidates = append(candidates, r)
			}
		}
	}

	data, err := os.ReadFile(path)
	if err != nil || !utf8.Valid(data) {
		return // unreadable or binary: nothing more to check
	}
	text := string(data)
	if minified(text) {
		return // generated single-line bundles: not human-reviewed anyway
	}
	for _, r := range candidates {
		if r.matchesContent(text) {
			res.Findings = append(res.Findings, finding(r, path))
		}
	}

	if rooted || matched {
		if hits := scanInvisible(text); len(hits) > 0 {
			if hiddenDecoder(text) {
				res.Findings = append(res.Findings, report.Finding{
					ID:        "MALFILE-UNICODE-DECODER",
					Source:     "malfile",
					Component:  path,
					Severity:   report.SeverityHigh,
					Summary:    "invisible Unicode payload plus a decoder call: payload-hiding pattern (GlassWorm-style)",
				})
			} else {
				res.Warnings = append(res.Warnings, report.Warning{
					Component: path,
					Reason:    describe(hits) + " — hidden payload or hidden instructions (Trojan Source, GlassWorm, MCP tool poisoning)",
				})
			}
		}
	}
}

// minified reports whether the text has a single huge line: generated
// bundles (min.js, built webviews) hide emoji and Function() calls in
// string literals, and no human reviews them anyway. Config files and
// hand-written source never look like this.
func minified(s string) bool {
	const maxLine = 5000
	line := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			line = 0
			continue
		}
		line++
		if line > maxLine {
			return true
		}
	}
	return false
}

// hiddenDecoder reports whether text carries invisible runes and, in any of
// its three views (raw, stripped, escape-decoded), a decoder call.
func hiddenDecoder(text string) bool {
	if len(scanInvisible(text)) == 0 {
		return false
	}
	stripped := stripInvisible(text)
	for _, v := range []string{text, stripped, decodeEscapes(stripped)} {
		if decoderRe.MatchString(v) {
			return true
		}
	}
	return false
}

func finding(r Rule, path string) report.Finding {
	return report.Finding{
		ID:        "MALFILE-" + r.ID,
		Source:     "malfile",
		Component:  path,
		Severity:   r.Severity,
		Summary:    r.Campaign + ": " + r.Summary,
	}
}
