// Package golang collects the Go modules linked into every Go binary on
// the machine, read straight from the binary's embedded build info with
// stdlib debug/buildinfo (no exec, same call on ELF, Mach-O and PE).
// Roots: the Go bin dir (GOBIN or GOPATH/bin), every PATH directory, and
// the common install dirs (~/.local/bin, /usr/local/bin, /opt/homebrew/bin,
// %LOCALAPPDATA%\Microsoft\WindowsApps). Non-Go binaries yield nothing and
// are not invented: the rule is inventory only what can be audited.
package golang

import (
	"context"
	"debug/buildinfo"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/devsec-audit/devsec-audit/internal/extract"
	"golang.org/x/sync/errgroup"
)

// New returns the go collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "go" }

// binConcurrency bounds how many binaries are read at once.
const binConcurrency = 8

// Collect reads build info from every Go binary under the roots, a few at
// a time. Identical module@version pairs across binaries collapse in
// normalize, whose Sources keep up to three binary paths plus a count.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	// The toolchain itself, captured BEFORE the errgroup: WithContext
	// cancels its derived context on Wait, and the GOVERSION call used to
	// run after it - the stdlib component silently never made it to the
	// SBOM (regression: TestCollectIncludesToolchain). OSV's Go vulndb
	// files stdlib advisories under the pseudo-package "stdlib"
	// (verified live: ~90 entries for 1.21).
	var pkgs []extract.Package
	if v, ok := extract.Run(ctx, "go", "env", "GOVERSION"); ok {
		if ver := strings.TrimPrefix(strings.TrimSpace(string(v)), "go"); ver != "" {
			pkgs = append(pkgs, extract.Package{Name: "stdlib", Version: ver, Ecosystem: "go", Source: "go toolchain"})
		}
	}

	var mu sync.Mutex
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(binConcurrency)
	for _, path := range candidateFiles(roots(ctx)) {
		path := path
		g.Go(func() error {
			if gctx.Err() != nil {
				return nil
			}
			info, err := buildinfo.ReadFile(path)
			if err != nil {
				return nil // not a Go binary, or unreadable: skip it
			}
			found := FromBuildInfo(info, path)
			mu.Lock()
			pkgs = append(pkgs, found...)
			mu.Unlock()
			return nil
		})
	}
	_ = g.Wait()
	return pkgs, nil
}

// roots lists every directory searched for Go binaries.
func roots(ctx context.Context) []string {
	var dirs []string
	goEnv := func(key string) string {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		out, ok := extract.Run(cctx, "go", "env", key)
		if !ok {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
	if bin := goEnv("GOBIN"); bin != "" {
		dirs = append(dirs, bin)
	} else if gp := goEnv("GOPATH"); gp != "" {
		dirs = append(dirs, filepath.Join(gp, "bin"))
	}
	dirs = append(dirs, filepath.SplitList(os.Getenv("PATH"))...)
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(home, ".local", "bin"))
	}
	if runtime.GOOS != "windows" {
		dirs = append(dirs, "/usr/local/bin")
		if runtime.GOOS == "darwin" {
			dirs = append(dirs, "/opt/homebrew/bin")
		}
	} else if local := os.Getenv("LOCALAPPDATA"); local != "" {
		dirs = append(dirs, filepath.Join(local, "Microsoft", "WindowsApps"))
	}
	return dirs
}

// candidateFiles lists the regular, executable-looking files of every
// root, each path once (the same binary is often on PATH and in GOBIN).
func candidateFiles(dirs []string) []string {
	seenDir := map[string]bool{}
	seenFile := map[string]bool{}
	var files []string
	for _, dir := range dirs {
		if dir == "" || seenDir[dir] {
			continue
		}
		seenDir[dir] = true
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue // missing or unreadable root: best-effort
		}
		for _, e := range entries {
			if e.IsDir() || strings.HasSuffix(e.Name(), "~") {
				continue
			}
			// Windows bin dirs are full of DLLs and scripts: only PE
			// executables carry build info worth opening.
			if runtime.GOOS == "windows" {
				ext := strings.ToLower(filepath.Ext(e.Name()))
				if ext != ".exe" && ext != ".com" {
					continue
				}
			}
			path := filepath.Join(dir, e.Name())
			if seenFile[path] {
				continue
			}
			if runtime.GOOS != "windows" {
				info, err := e.Info()
				if err != nil || info.Mode().Perm()&0o111 == 0 {
					continue
				}
			}
			seenFile[path] = true
			files = append(files, path)
		}
	}
	return files
}
