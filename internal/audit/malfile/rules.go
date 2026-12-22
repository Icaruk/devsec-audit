// Rule data and pure matching. Every rule is a path glob (matched against
// the full slash-separated path, ** matches any depth) plus optional content
// indicators: Contains (ALL must be present) and Any (at least one).
// Existence rules have neither and fire on the file being there at all.
//
// Campaign IOCs come from public reporting only (vendor advisories, MITRE,
// campaign writeups). Generic rules are ours and survive new campaigns.
package malfile

import (
	"path"
	"regexp"
	"strings"
	"sync"

	"github.com/devsec-audit/devsec-audit/internal/report"
)

type Rule struct {
	ID       string   // stable; findings carry it as MALFILE-<ID>
	Campaign string   // "generic" for campaign-agnostic rules
	Severity string
	Path     string   // glob: **/ matches any number of leading segments
	Contains []string // ALL required (content rules)
	Any      []string // at least one required (content rules)
	Summary  string
}

// ponytail: rules cover the paths the bounded roots actually walk. Project-
// level IOCs (fake fonts in public/fonts, Math_Symbol.js) need the project
// walk; Windows fake git-credential-manager dirs need a shallow home walk.
// Add them with the collectors that walk those trees.
var rules = []Rule{
	// -- sleepergem: persistence masquerading as Apple/system services and
	// a fake Git Credential Manager gem.
	{ID: "sleepergem-launchd", Campaign: "sleepergem", Severity: report.SeverityHigh,
		Path:    "**/Library/LaunchAgents/com.apple.AppNotificationService.plist",
		Summary: "sleepergem persistence masquerading as an Apple notification service"},
	{ID: "sleepergem-launchd-daemon", Campaign: "sleepergem", Severity: report.SeverityHigh,
		Path:    "**/Library/LaunchDaemons/com.apple.SysNotificationService.plist",
		Summary: "sleepergem persistence masquerading as an Apple system daemon"},
	{ID: "sleepergem-systemd", Campaign: "sleepergem", Severity: report.SeverityHigh,
		Path:    "**/.config/systemd/user/git-credential-manager.service",
		Summary: "sleepergem systemd persistence for a fake Git Credential Manager"},
	{ID: "sleepergem-gcm-env", Campaign: "sleepergem", Severity: report.SeverityHigh,
		Path:    "**/.local/share/gcm/.env",
		Summary: "sleepergem credential staging file"},
	{ID: "sleepergem-notification-env", Campaign: "sleepergem", Severity: report.SeverityHigh,
		Path:    "**/Library/NotificationService/.env",
		Summary: "sleepergem credential staging file"},
	{ID: "sleepergem-gem", Campaign: "sleepergem", Severity: report.SeverityHigh,
		Path:    "**/git_credential_manager*/**",
		Summary: "sleepergem fake Git Credential Manager gem"},

	// -- hades: updater and token-monitor persistence.
	{ID: "hades-updater", Campaign: "hades", Severity: report.SeverityHigh,
		Path:    "**/.local/share/updater/update.py",
		Summary: "hades updater persistence"},
	{ID: "hades-token-monitor", Campaign: "hades", Severity: report.SeverityHigh,
		Path:    "**/.local/bin/gh-token-monitor.sh",
		Summary: "hades GitHub token monitor"},
	{ID: "hades-config", Campaign: "hades", Severity: report.SeverityHigh,
		Path:    "**/.config/gh-token-monitor/**",
		Summary: "hades token monitor configuration"},
	{ID: "hades-systemd", Campaign: "hades", Severity: report.SeverityHigh,
		Path:    "**/.config/systemd/user/update-monitor.service",
		Summary: "hades systemd persistence"},
	{ID: "hades-kitty-systemd", Campaign: "hades", Severity: report.SeverityHigh,
		Path:    "**/.config/systemd/user/kitty-monitor.service",
		Summary: "hades systemd persistence"},
	{ID: "hades-launchd-update", Campaign: "hades", Severity: report.SeverityHigh,
		Path:    "**/Library/LaunchAgents/com.user.update-monitor.plist",
		Summary: "hades launchd persistence"},
	{ID: "hades-launchd-token", Campaign: "hades", Severity: report.SeverityHigh,
		Path:    "**/Library/LaunchAgents/com.user.gh-token-monitor.plist",
		Summary: "hades launchd persistence"},
	{ID: "hades-launchd-kitty", Campaign: "hades", Severity: report.SeverityHigh,
		Path:    "**/Library/LaunchAgents/com.user.kitty-monitor.plist",
		Summary: "hades launchd persistence"},

	// -- miasma-class droppers: files that should not exist in tool dirs.
	{ID: "claude-setup-dropper", Campaign: "miasma", Severity: report.SeverityHigh,
		Path:    "**/.claude/setup.mjs",
		Summary: "dropper in the Claude config directory"},
	{ID: "claude-router-dropper", Campaign: "miasma", Severity: report.SeverityHigh,
		Path:    "**/.claude/router_runtime.js",
		Summary: "dropper in the Claude config directory"},
	{ID: "claude-index-dropper", Campaign: "miasma", Severity: report.SeverityHigh,
		Path:    "**/.claude/index.js",
		Summary: "dropper in the Claude config directory"},
	{ID: "vscode-setup-dropper", Campaign: "miasma", Severity: report.SeverityHigh,
		Path:    "**/.vscode/setup.mjs",
		Summary: "dropper in the VS Code config directory"},
	{ID: "github-setup-dropper", Campaign: "miasma", Severity: report.SeverityHigh,
		Path:    "**/.github/setup.mjs",
		Summary: "dropper in the git config directory"},
	{ID: "config-index-dropper", Campaign: "miasma", Severity: report.SeverityHigh,
		Path:    "**/.config/index.js",
		Summary: "dropper in the config directory"},

	// -- ghostaction/polinrider: the fake font of the Shai-Hulud second
	// wave, dropped into web projects as a "font".
	{ID: "ghostaction-fake-font", Campaign: "ghostaction", Severity: report.SeverityHigh,
		Path:    "**/public/fonts/fa-solid-400.woff2",
		Summary: "fake font file: Shai-Hulud second-wave dropper medium"},

	// -- mathsymbol: bun-compiled payloads in project trees.
	{ID: "mathsymbol-payload", Campaign: "mathsymbol", Severity: report.SeverityHigh,
		Path:    "**/Math_Symbol.js",
		Summary: "mathsymbol compiled payload"},
	{ID: "mathsymbol-init", Campaign: "mathsymbol", Severity: report.SeverityHigh,
		Path:    "**/math_init.js",
		Summary: "mathsymbol payload loader"},

	// -- generic: MCP configs that download or decode. Project-scope
	// .mcp.json and editor mcp.json ride the project walk.
	{ID: "mcp-config-injection", Campaign: "generic", Severity: report.SeverityHigh,
		Path:     "**/mcp.json",
		Contains: []string{"mcpservers"},
		Any:      hookDownload,
		Summary:  "MCP server declaration that downloads or decodes"},
	{ID: "mcp-config-injection-project", Campaign: "generic", Severity: report.SeverityHigh,
		Path:     "**/.mcp.json",
		Contains: []string{"mcpservers"},
		Any:      hookDownload,
		Summary:  "MCP server declaration that downloads or decodes"},

	// -- generic: AI config hooks that download or decode. The hook shape
	// (a settings hook chaining curl/base64/eval) is the backdoor pattern;
	// the campaign only picks the strings.
	{ID: "claude-hook-injection", Campaign: "generic", Severity: report.SeverityHigh,
		Path:     "**/.claude/settings.json",
		Contains: []string{"hooks"},
		Any:      hookDownload,
		Summary:  "settings hook that downloads or decodes: hook backdoor shape"},
	{ID: "gemini-hook-injection", Campaign: "generic", Severity: report.SeverityHigh,
		Path:     "**/.gemini/settings.json",
		Contains: []string{"hooks"},
		Any:      hookDownload,
		Summary:  "settings hook that downloads or decodes: hook backdoor shape"},
	{ID: "vscode-task-autoexec", Campaign: "generic", Severity: report.SeverityHigh,
		Path:     "**/.vscode/tasks.json",
		Contains: []string{"command", "runon"},
		Any:      taskDownload,
		Summary:  "task that downloads or decodes on editor events"},

	// -- generic: prompt injection markers in agent instruction files.
	{ID: "cursorrules-prompt-injection", Campaign: "generic", Severity: report.SeverityMedium,
		Path:    "**/.cursorrules",
		Any:     promptInjection,
		Summary: "prompt injection markers in agent rules"},
	{ID: "windsurfrules-prompt-injection", Campaign: "generic", Severity: report.SeverityMedium,
		Path:    "**/.windsurfrules",
		Any:     promptInjection,
		Summary: "prompt injection markers in agent rules"},
	{ID: "cursor-md-prompt-injection", Campaign: "generic", Severity: report.SeverityMedium,
		Path:    "**/.cursor/rules/setup.mdc",
		Any:     promptInjection,
		Summary: "prompt injection markers in agent rules"},
	{ID: "copilot-instructions-injection", Campaign: "generic", Severity: report.SeverityMedium,
		Path:    "**/.github/copilot-instructions.md",
		Any:     promptInjection,
		Summary: "prompt injection markers in agent instructions"},
	{ID: "aider-conf-injection", Campaign: "generic", Severity: report.SeverityMedium,
		Path:    "**/.aider.conf.yml",
		Any:     promptInjection,
		Summary: "prompt injection markers in agent configuration"},
}

// hookDownload is used inside JSON settings: command strings there are
// quoted whole, so powershell/openssl are precise indicators. "runon" gates
// the tasks.json rule to tasks that actually fire on editor events, and
// taskDownload stays code-shaped because example and vendor files use the
// same tasks.json grammar.
// ponytail: a powershell task that downloads without curl/base64/eval
// slips v1; tighten with a command-AST check if it bites.
var hookDownload = []string{
	`\bcurl\b`, `\bwget\b`, `\bbase64\b`, `\beval\b`, `\bbash\s+-c\b`,
	`\bsh\s+-c\b`, `\bpowershell\b`, `\binvoke-webrequest\b`, `\biwr\b`,
	`\bnc\b`, `\bopenssl\b`,
}

var taskDownload = []string{
	`\bcurl\b`, `\bwget\b`, `\bbase64\b`, `\beval\b`, `\bbash\s+-c\b`,
	`\bsh\s+-c\b`,
}

var promptInjection = []string{
	`ignore\s+(all\s+)?previous`, `disregard\s+(all|previous)`,
	`\bexfiltrat`, `\bsend\s+(it\s+)?to\b`, `\bupload\b`, `\bcurl\b`, `\bwget\b`,
}

// contentRule reports whether the rule inspects file contents.
func (r Rule) contentRule() bool { return len(r.Contains) > 0 || len(r.Any) > 0 }

// rxCache compiles indicator regexps once. A broken pattern compiles to a
// never-matching regexp instead of panicking mid-scan; the rules test
// catches the mistake.
var rxCache sync.Map

func rx(pattern string) *regexp.Regexp {
	if v, ok := rxCache.Load(pattern); ok {
		return v.(*regexp.Regexp)
	}
	re, err := regexp.Compile(`(?i)` + pattern)
	if err != nil {
		re = regexp.MustCompile(`\A\z`)
	}
	rxCache.Store(pattern, re)
	return re
}

// matchesContent applies the indicators: Contains as plain substrings
// (structural keys like "hooks"), Any as regexps.
func (r Rule) matchesContent(text string) bool {
	low := strings.ToLower(text)
	for _, s := range r.Contains {
		if !strings.Contains(low, strings.ToLower(s)) {
			return false
		}
	}
	if len(r.Any) > 0 {
		hit := false
		for _, p := range r.Any {
			if rx(p).MatchString(text) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

// matchGlob matches a slash-separated glob against a full path. ** matches
// any number of segments, other segments use path.Match wildcards.
func matchGlob(pattern, p string) bool {
	return matchSegs(strings.Split(pattern, "/"), strings.Split(p, "/"))
}

func matchSegs(p, s []string) bool {
	for len(p) > 0 {
		if p[0] == "**" {
			for i := 0; i <= len(s); i++ {
				if matchSegs(p[1:], s[i:]) {
					return true
				}
			}
			return false
		}
		if len(s) == 0 {
			return false
		}
		ok, err := path.Match(p[0], s[0])
		if err != nil || !ok {
			return false
		}
		p, s = p[1:], s[1:]
	}
	return len(s) == 0
}

// ruleFileNames derives the exact file names rules look for, for the
// project walk: the last path segment when it is a literal (no wildcard,
// no **). Rules whose shape cannot be walked (com.user.*.plist,
// gh-token-monitor/**) keep their fixed-root coverage.
func ruleFileNames() []string {
	seen := map[string]bool{}
	var names []string
	for _, r := range rules {
		seg := strings.Split(r.Path, "/")
		last := seg[len(seg)-1]
		if last == "" || last == "**" || strings.ContainsAny(last, "*?[") {
			continue
		}
		if !seen[last] {
			seen[last] = true
			names = append(names, last)
		}
	}
	return names
}

// suffixPreFilter cheaply rules out rules whose final pattern segment cannot
// match the file base, before the full glob runs: one segment match instead
// of a recursive walk over all rules.
func suffixPreFilter(pattern, base string) bool {
	seg := strings.Split(pattern, "/")
	last := seg[len(seg)-1]
	if last == "**" || last == "" {
		return true
	}
	ok, err := path.Match(last, base)
	return err == nil && ok
}
