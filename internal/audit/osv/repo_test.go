package osv

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// Real info/refs payload captured from a tagged repository (from
// Icaruk/safe-extension-updater's own fixture): vscode- prefixed tags,
// annotated peels, branches.
func realRefs(t *testing.T) map[string]string {
	t.Helper()
	b, err := os.ReadFile("testdata/info_refs.txt")
	if err != nil {
		t.Fatal(err)
	}
	return parseInfoRefs(string(b))
}

func TestParseInfoRefsRealPayload(t *testing.T) {
	tags := realRefs(t)
	if len(tags) == 0 {
		t.Fatal("no tags parsed from the real payload")
	}
	for name, sha := range tags {
		if len(sha) < 40 {
			t.Errorf("tag %q carries a %d-char sha", name, len(sha))
		}
		if strings.ContainsAny(name, "/\x00") {
			t.Errorf("keys must be bare tag names, got %q", name)
		}
	}
}

// Annotated tags: the peeled `<name>{}` line carries the commit and wins.
func TestParseInfoRefsPeeledWins(t *testing.T) {
	lines := []string{
		pkt("# service=git-upload-pack"),
		"0000",
		pkt("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa refs/tags/v1.0.0"),
		pkt("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb refs/tags/v1.0.0^{}"),
		pkt("cccccccccccccccccccccccccccccccccccccccc refs/heads/main"),
		"0000",
	}
	tags := parseInfoRefs(strings.Join(lines, ""))
	if tags["v1.0.0"] != strings.Repeat("b", 40) {
		t.Errorf("peeled commit must win, got %v", tags)
	}
	if _, ok := tags["main"]; ok {
		t.Errorf("branches are not tags: %v", tags)
	}
}

// pkt frames one ref line the way git-upload-pack does: 4 hex chars of
// length (itself included) followed by the line.
func pkt(line string) string {
	return fmt.Sprintf("%04x%s", len(line)+4, line)
}

func TestExtensionTagsPrefersVscodeTags(t *testing.T) {
	tags := map[string]string{
		"v1.0.0":        "a",
		"vscode-v1.0.1": "b",
		"cli-v2.0.0":    "c",
	}
	got := extensionTags(tags)
	if len(got) != 1 || got["v1.0.1"] != "b" {
		t.Errorf("got %v, want only the vscode- tags keyed bare", got)
	}
	if all := extensionTags(map[string]string{"v1.0.0": "a"}); all["v1.0.0"] != "a" {
		t.Errorf("repos without vscode- tags keep every tag: %v", all)
	}
}

func TestTagShasBothSpellings(t *testing.T) {
	tags := map[string]string{"1.2.3": "a", "v1.2.3": "b"}
	got := tagShas(tags, "1.2.3")
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("got %v, want both commits", got)
	}
	if tagShas(tags, "9.9.9") != nil {
		t.Error("unknown version must return no commits")
	}
}

func TestRepoSlug(t *testing.T) {
	for url, want := range map[string]string{
		"https://github.com/owner/repo":             "owner/repo",
		"https://github.com/owner/repo.git":         "owner/repo",
		"git@github.com:owner/repo.git":             "owner/repo",
		"github:owner/repo":                         "owner/repo", // npm shorthand, e.g. biome
		"owner/repo":                                "owner/repo",
		"https://gitlab.com/owner/repo":             "",
		"https://github.com/owner/repo/tree/main/x": "",
	} {
		if got := repoSlug(url); got != want {
			t.Errorf("repoSlug(%q) = %q, want %q", url, got, want)
		}
	}
}
