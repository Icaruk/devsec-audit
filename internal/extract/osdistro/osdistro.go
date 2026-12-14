// Package osdistro answers "which distro is this", which OS package purls
// need as their namespace: pkg:deb/ubuntu/tar, pkg:deb/debian/tar,
// pkg:apk/alpine/tar. OSV matches on it (verified: without the namespace an
// OS package purl returns nothing).
package osdistro

import (
	"bufio"
	"os"
	"strings"
)

// file is where Linux distributions publish their identity.
const file = "/etc/os-release"

// ID returns the distro id ("ubuntu", "debian", "alpine", "fedora") and
// whether it could be read. Empty means "unknown": the purl then has no
// namespace and OSV will not match it.
func ID() (string, bool) {
	return idFrom(file)
}

// idFrom parses an os-release file: KEY=value lines, values optionally quoted.
func idFrom(path string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "ID=") {
			continue
		}
		v := strings.TrimSpace(strings.TrimPrefix(line, "ID="))
		v = strings.Trim(v, `"'`)
		return strings.ToLower(v), v != ""
	}
	return "", false
}
