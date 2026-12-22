package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// Source-repository identity for VS Code extensions. Advisories filed
// against a repository (GIT ranges) are keyed by tag commit, not by
// package: to match them, read the manifest `repository`, list the repo's
// git tags over git-over-HTTP (same data as `git ls-remote --tags`, no
// API quota), and query OSV with the commits of the installed version's
// tags. Ported from Icaruk/safe-extension-updater, verified live there.

var githubSlug = regexp.MustCompile(`(?i)github\.com[/:]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$`)

var plainSlug = regexp.MustCompile(`^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$`)

// repoSlug narrows a repository URL into an owner/repo slug, "" when the
// repo is not on GitHub (OSV GIT ranges overwhelmingly are; other hosts
// stay out of scope). Manifests use several spellings: full URLs, the
// "github:owner/repo" shorthand, and bare "owner/repo".
func repoSlug(raw string) string {
	if m := githubSlug.FindStringSubmatch(raw); m != nil {
		return m[1] + "/" + strings.TrimSuffix(m[2], ".git")
	}
	if s, ok := strings.CutPrefix(raw, "github:"); ok {
		raw = s
	}
	if m := plainSlug.FindStringSubmatch(strings.TrimSuffix(raw, ".git")); m != nil {
		return m[1] + "/" + m[2]
	}
	return ""
}

// parseInfoRefs reads a git-upload-pack info/refs payload into
// tag name -> commit sha. Pkt-line format: 4 hex chars of line length
// (itself included), "0000" = flush; the first line may carry
// capabilities after a NUL. A `refs/tags/<name>{}` peeled line holds the
// real commit of an annotated tag and wins over the tag-object sha.
func parseInfoRefs(payload string) map[string]string {
	tags := map[string]string{}
	for off := 0; off+4 <= len(payload); {
		header := payload[off : off+4]
		if header == "0000" {
			off += 4
			continue
		}
		// ParseUint rejects anything that is not 4 hex digits, which is all
		// the validation the framing needs.
		length, err := strconv.ParseUint(header, 16, 16)
		if err != nil || length < 4 || off+int(length) > len(payload) {
			break
		}
		line := payload[off+4 : off+int(length)]
		off += int(length)

		if strings.HasPrefix(line, "#") {
			continue
		}
		ref := strings.TrimRight(strings.SplitN(line, "\x00", 2)[0], "\r\n")
		m := tagRef.FindStringSubmatch(ref)
		if m == nil {
			continue // HEAD, refs/heads/* and friends
		}
		if m[3] != "" || tags[m[2]] == "" {
			tags[m[2]] = m[1]
		}
	}
	return tags
}

var tagRef = regexp.MustCompile(`^([0-9a-f]{40,64}) refs/tags/(.+?)(\^\{\})?$`)

// extensionTags keeps the tags of the extension's own releases, keyed
// without their `vscode-` prefix. Monorepos tag other components with the
// same version numbers (sst/opencode: `v1.0.0` is the CLI, the extension
// is `vscode-v1.0.0`): querying the CLI tag's commit pins the CLI's CVEs
// onto the extension, even for forks sharing pre-fork commits.
// ponytail: a repo mixing bare and `vscode-` tags across versions loses
// its bare identity; allow per-version fallback if one shows up.
func extensionTags(tags map[string]string) map[string]string {
	stripped := map[string]string{}
	for name, sha := range tags {
		if rest, ok := strings.CutPrefix(name, "vscode-"); ok {
			stripped[rest] = sha
		}
	}
	if len(stripped) > 0 {
		return stripped
	}
	return tags
}

// tagShas returns the commits of one version's tags. Repositories keep
// separate `1.2.3` and `v1.2.3` tags (often different commits): both.
func tagShas(tags map[string]string, version string) []string {
	if version == "" {
		return nil
	}
	var shas []string
	seen := map[string]bool{}
	for _, name := range []string{version, "v" + version} {
		if sha := tags[name]; sha != "" && !seen[sha] {
			seen[sha] = true
			shas = append(shas, sha)
		}
	}
	return shas
}

// githubHostForTest is github.com in production; the repo-identity test
// points it at a fake server.
var githubHostForTest = "https://github.com"

// RepoTags lists a repository's tags for other sources that need release
// identities (the apps currency source): the same git-over-HTTP read and
// tag -> sha map the GIT-range matching uses.
func RepoTags(ctx context.Context, client *http.Client, slug string) map[string]string {
	return fetchRepoTags(ctx, client, slug)
}

// fetchRepoTags lists a repository's tags over git-over-HTTP. A non-200
// (private, gone, renamed) yields no tags: callers fail open.
func fetchRepoTags(ctx context.Context, client *http.Client, slug string) map[string]string {	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("%s/%s.git/info/refs?service=git-upload-pack", githubHostForTest, slug), nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "devsec-audit")
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			resp.Body.Close()
		}
		return nil
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil
	}
	return parseInfoRefs(string(body))
}

// entryRepos lists the repository slugs an advisory's GIT ranges are filed
// against, ""-free. Advisories without GIT ranges match by package only.
func entryRepos(body []byte) map[string]bool {
	var v struct {
		Affected []struct {
			Ranges []struct {
				Type string `json:"type"`
				Repo string `json:"repo"`
			} `json:"ranges"`
		} `json:"affected"`
	}
	if json.Unmarshal(body, &v) != nil {
		return nil
	}
	repos := map[string]bool{}
	for _, a := range v.Affected {
		for _, r := range a.Ranges {
			if r.Type == "GIT" {
				if slug := repoSlug(r.Repo); slug != "" {
					repos[slug] = true
				}
			}
		}
	}
	return repos
}
