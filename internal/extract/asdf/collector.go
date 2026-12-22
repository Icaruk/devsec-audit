// Package asdf collects every runtime installed with asdf: the installs
// tree is one directory per plugin, each holding one directory per version
// (~/.asdf/installs/nodejs/20.11.1). All of asdf's plugins are reported
// (nodejs, python, ruby...): the audit sources judge which are runtimes.
package asdf

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the asdf collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "asdf" }

// Collect lists "plugin/version" lines from the installs tree. No exec:
// asdf's state is the directory tree. $ASDF_DATA_DIR relocates it.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	base := os.Getenv("ASDF_DATA_DIR")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, nil
		}
		base = filepath.Join(home, ".asdf")
	}
	plugins, err := os.ReadDir(filepath.Join(base, "installs"))
	if err != nil {
		return nil, nil // asdf not installed: no packages, no error
	}
	var lines []string
	for _, p := range plugins {
		if !p.IsDir() {
			continue
		}
		versions, err := os.ReadDir(filepath.Join(base, "installs", p.Name()))
		if err != nil {
			continue
		}
		for _, v := range versions {
			if v.IsDir() {
				lines = append(lines, p.Name()+"/"+v.Name())
			}
		}
	}
	return Parse([]byte(strings.Join(lines, "\n"))), nil
}
