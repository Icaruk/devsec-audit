//go:build container

// Package container is the integration test: it scans a running test
// container and asserts the result the Containerfile should produce. It
// needs a container already running (`task up`); `task test:container` does
// that around it.
//
// Expectations are about what the Containerfile installs, not about the
// machine. Two rules learned the hard way:
//   - assert PURLS, not ecosystems: a package installed by npm, pnpm and bun
//     is one component (same purl), and which ecosystem keeps it is random.
//   - pinned samples get exact versions; unpinned ones (ruff, psr/log) only
//     a purl prefix, or the test breaks on every image rebuild.
package container

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

type report struct {
	Config string `json:"config"`
	SBOM   struct {
		Components []struct {
			Name      string `json:"name"`
			Version   string `json:"version"`
			Ecosystem string `json:"ecosystem"`
			Namespace string `json:"namespace"`
			PURL      string `json:"purl"`
		} `json:"components"`
	} `json:"sbom"`
	Findings []struct {
		ID        string `json:"id"`
		Component string `json:"component"`
		Severity  string `json:"severity"`
		Source    string `json:"source"`
	} `json:"findings"`
}

// startContainer starts a disposable container and removes it when the test
// ends. The image must exist (`task container:build`).
func startContainer(t *testing.T) string {
	t.Helper()
	ctr := os.Getenv("KIRI_CTR")
	if ctr == "" {
		ctr = "devsec-audit-test-run"
	}
	image := os.Getenv("KIRI_IMAGE")
	if image == "" {
		image = "devsec-audit-test"
	}
	_ = exec.Command("kiri", "rm", "-f", ctr).Run()
	if out, err := exec.Command("kiri", "run", "-d", "--name", ctr, "--entrypoint", "sleep", image, "infinity").CombinedOutput(); err != nil {
		t.Fatalf("cannot start %s: %v\n%s", image, err, out)
	}
	t.Cleanup(func() { _ = exec.Command("kiri", "rm", "-f", ctr).Run() })
	return ctr
}

// scan runs the scanner inside the container and parses the report.
func scan(t *testing.T, ctr string) report {
	t.Helper()
	out, err := exec.Command("kiri", "exec", ctr, "devsec-audit", "scan", "-o", "json").Output()
	if err != nil {
		t.Fatalf("scan in %s failed: %v", ctr, err)
	}
	var r report
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("scan output is not a report: %v", err)
	}
	return r
}

func TestContainerScan(t *testing.T) {
	r := scan(t, startContainer(t))
	purls := map[string]bool{}
	for _, c := range r.SBOM.Components {
		if purls[c.PURL] {
			t.Errorf("duplicate purl in SBOM: %s", c.PURL)
		}
		purls[c.PURL] = true
		if c.Version == "" {
			t.Errorf("component with no version: %+v", c)
		}
	}
	findings := map[string][]string{}
	for _, f := range r.Findings {
		if !purls[f.Component] {
			t.Errorf("finding %s references a component not in the SBOM: %s", f.ID, f.Component)
		}
		findings[f.Component] = append(findings[f.Component], f.ID)
	}

	// One purl per package manager: proves each collector ran and parsed.
	for _, want := range []string{
		"pkg:npm/lodash@4.17.20", // npm, pnpm or bun (deduped)
		"pkg:npm/minimist@0.2.1",
		"pkg:npm/tar@4.4.8",
		"pkg:npm/typescript@5.4.5",
		"pkg:npm/art-template@4.13.4", // compromised-packages feed fixture
		"pkg:npm/evil-pkg@1.0.0", // inert postinstall fixture
		"pkg:cargo/dsa-hello@0.1.0",
		"pkg:pypi/Django@2.2", // pip3 install django==2.2.0
		"pkg:pypi/django@2.2", // uv tool install django==2.2.0 (case differs)
		"pkg:pypi/urllib3@1.24.1",
		"pkg:gem/rack@1.6.11",
		"pkg:composer/psr%2Flog@1.1.4",
		"pkg:golang/golang.org/x/text@0.3.0", // linked by test/samples/gotool
		"pkg:golang/github.com/spf13/cobra-cli@1.3.0",
		"pkg:generic/evilcorp.stealer@1.0.0", // fake vscode extension
		"pkg:generic/microsoft.example@1.0.0",
		"pkg:swift/github.com/apple/swift-nio@2.62.0", // Package.resolved fixture
	} {
		if !purls[want] {
			t.Errorf("missing component %s", want)
		}
	}
	// Unpinned in the Containerfile: only the package, not the version.
	for _, prefix := range []string{"pkg:pypi/ruff@", "pkg:composer/psr%2Flog@"} {
		found := false
		for p := range purls {
			found = found || strings.HasPrefix(p, prefix)
		}
		if !found {
			t.Errorf("no component with prefix %s", prefix)
		}
	}
	// Drift-prone sets (the base image moves): only a floor.
	for eco, min := range map[string]int{"dpkg": 150, "gem": 60, "pip": 12} {
		n := 0
		for _, c := range r.SBOM.Components {
			if c.Ecosystem == eco {
				n++
			}
		}
		if n < min {
			t.Errorf("%s: %d components, want at least %d", eco, n, min)
		}
	}

	// OS packages only match OSV through the distro in the purl namespace:
	// pkg:deb (no namespace) returns nothing, pkg:deb/ubuntu/<pkg> works.
	osPkgs, osFindings := 0, 0
	for _, c := range r.SBOM.Components {
		if c.Ecosystem != "dpkg" {
			continue
		}
		osPkgs++
		if c.Namespace == "" || !strings.HasPrefix(c.PURL, "pkg:deb/"+c.Namespace+"/") {
			t.Errorf("OS package without a distro namespace: %+v", c)
		}
		osFindings += len(findings[c.PURL])
	}
	if osPkgs == 0 {
		t.Error("no dpkg components")
	}
	if osFindings == 0 {
		t.Error("no findings on OS packages: the dpkg purl namespace is not reaching OSV")
	}
	t.Logf("OS packages: %d components, %d findings", osPkgs, osFindings)

	// Advisory IDs are stable; counts grow over time, so check membership.
	for purl, id := range map[string]string{
		"pkg:npm/minimist@0.2.1":                          "GHSA-xvch-5gv4-984h",
		"pkg:npm/lodash@4.17.20":                          "GHSA-29mw-wpgm-hmr9",
		"pkg:gem/rack@1.6.11":                             "GHSA-22f2-v57c-j9cx",
		"pkg:pypi/urllib3@1.24.1":                         "GHSA-2xpw-w6gg-jr37",
		"pkg:pypi/Django@2.2":                             "GHSA-2gwj-7jmv-h26r",
		"pkg:golang/golang.org/x/text@0.3.0":          "GO-2020-0015",
		"pkg:golang/github.com/spf13/cobra-cli@1.3.0": "", // no known advisory
		"pkg:swift/github.com/apple/swift-nio@2.62.0": "GHSA-cq87-8r7h-962v",
		"pkg:npm/art-template@4.13.4":                 "COMPROMISED-npm-art-template",
	} {
		if id == "" {
			continue
		}
		if !contains(findings[purl], id) {
			t.Errorf("%s: want finding %s, got %v", purl, id, findings[purl])
		}
	}
	// OSV indexes the fixture's postinstall as malware (MAL-*). The id is
	// theirs to change, so only require that something was flagged.
	if len(findings["pkg:npm/evil-pkg@1.0.0"]) == 0 {
		t.Errorf("evil-pkg was not flagged as malware")
	}

	t.Logf("%d components, %d findings", len(r.SBOM.Components), len(r.Findings))
	fmt.Println("scan of the container matches the expected result")
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

