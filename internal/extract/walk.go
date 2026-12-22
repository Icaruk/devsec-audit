// Lockfile walking: the project-dependency half of package collection.
// Every lockfile-based ecosystem (yarn today, pub/Cargo later) is the same
// shape: walk the user's home for the lockfile name, bounded by a skip
// list of directories no project ever lives in, and read what is found.
// Unreadable trees (macOS TCC without Full Disk Access) are skipped
// silently: best-effort, never a scan error.
package extract

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// LockfileSkip are directory names never worth walking: package caches,
// OS state and media trees dwarf project trees and hold no lockfiles
// worth auditing (the osv-scanner fixtures under ~/go/pkg/mod are exactly
// the noise this list avoids).
var LockfileSkip = map[string]bool{
	"node_modules": true, ".git": true, "vendor": true, "target": true,
	"dist": true, "build": true, ".cache": true, "Caches": true, "Cache": true,
	"pkg": true, "site-packages": true, "__pycache__": true, ".gradle": true,
	"Library": true, "go": true, ".Trash": true,
	"Movies": true, "Music": true, "Pictures": true, "Photos": true,
	"Applications": true, "registry.cd": true,
	// .bun is the install CACHE: every cached package carries its own
	// yarn.lock (dev dependencies of a tarball that once got installed).
	// Those are not installed software — a real scan found 960 phantom
	// components and 233 real-CVE findings about nothing runnable. Bun's
	// actual globals come from the bun collector. (.m2 stays walkable:
	// the maven collector's whole source IS that repository.)
	".bun": true,
}

// WalkLockfiles returns every file named filename under the user's home,
// depth-unbounded but skip-list bounded. Context cancellation stops the
// walk between directories.
func WalkLockfiles(ctx context.Context, filename string) []string {
	return WalkProjectFiles(ctx, filename)
}

// WalkSuffixFiles returns every file under the user's home whose name
// ends with suffix (maven's artifacts are named
// <artifact>-<version>.pom.properties). Bounded by the same skip list.
func WalkSuffixFiles(ctx context.Context, suffix string) []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	var found []string
	_ = filepath.WalkDir(home, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return fs.SkipAll
		}
		if err != nil {
			return nil // unreadable (TCC, permissions): best-effort
		}
		if d.IsDir() {
			if LockfileSkip[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), suffix) {
			found = append(found, path)
		}
		return nil
	})
	return found
}

// WalkProjectFiles returns every file under the user's home whose base
// name is exactly one of names, bounded by the same skip list. Wildcard
// names are ignored: exact names only (rules with wildcard-shaped last
// segments keep their fixed-root coverage).
func WalkProjectFiles(ctx context.Context, names ...string) []string {
	if len(names) == 0 {
		return nil
	}
	set := map[string]bool{}
	for _, n := range names {
		if n != "" && !strings.ContainsAny(n, "*?[") {
			set[n] = true
		}
	}
	if len(set) == 0 {
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	var found []string
	_ = filepath.WalkDir(home, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return fs.SkipAll
		}
		if err != nil {
			return nil // unreadable (TCC, permissions): best-effort
		}
		if d.IsDir() {
			if LockfileSkip[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if set[d.Name()] {
			found = append(found, path)
		}
		return nil
	})
	return found
}
