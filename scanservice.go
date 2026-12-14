//go:build !cli

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/appversion"
	"github.com/devsec-audit/devsec-audit/internal/config"
	"github.com/devsec-audit/devsec-audit/internal/export"
	"github.com/devsec-audit/devsec-audit/internal/extract"
	"github.com/devsec-audit/devsec-audit/internal/report"
	"github.com/devsec-audit/devsec-audit/internal/task"
	"github.com/wailsapp/wails/v3/pkg/application"
)

// ScanProgress is emitted on "scan:progress" as the pipeline advances, so the
// UI can render a live checklist (stage, item, done).
type ScanProgress struct {
	Phase   string `json:"phase"`
	Item    string `json:"item"`
	Done    bool   `json:"done"`
	Message string `json:"message,omitempty"`
}

// ScanService exposes the scanner to the frontend. It is a plain struct with
// no runtime context: the app instance is injected in the constructor so the
// service can emit events.
type ScanService struct {
	app  *application.App
	last *report.Report // last scan, for SaveReport
}

// NewScanService injects the application instance for event emission.
func NewScanService(app *application.App) *ScanService {
	return &ScanService{app: app}
}

// Scan runs the pipeline. An empty configPath goes through the same
// discovery as the CLI ($DEVSEC_AUDIT_CONFIG, ./devsec-audit.yaml, user
// config dir, defaults). The config actually used is in Report.Config.
func (s *ScanService) Scan(configPath string) (*report.Report, error) {
	_, cfg, err := config.Resolve(configPath)
	if err != nil {
		return nil, err
	}

	runner := task.NewRunner(cfg)
	runner.OnProgress = func(stage, item string, done bool) {
		s.emitProgress(stage, item, done)
	}
	rep, err := runner.Run(context.Background())
	if err != nil {
		return nil, err
	}
	s.last = rep
	s.emit("done", "scan complete")
	return rep, nil
}

// OpenConfigFolder opens in Explorer the folder that holds the resolved
// config, falling back to the user config dir when defaults are in use.
func (s *ScanService) OpenConfigFolder(resolved string) error {
	dir := config.UserDir()
	if resolved != "" {
		dir = filepath.Dir(resolved)
	}
	return s.app.Browser.OpenURL(dir)
}

// ReadConfigFile returns the raw YAML of a config file for the editor.
func (s *ScanService) ReadConfigFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// WriteConfigFile validates (syntax + schema + config rules) and writes
// atomically. It refuses to touch the file when there are problems.
func (s *ScanService) WriteConfigFile(path, content string) error {
	return config.WriteFile(path, []byte(content))
}

// SaveReport writes the last scan to path as "text" (the same table the CLI
// prints) or "json" (the same shape `scan -o json` emits).
func (s *ScanService) SaveReport(format, path string) error {
	if s.last == nil {
		return errors.New("nothing scanned yet")
	}
	switch format {
	case "text":
		return os.WriteFile(path, []byte(report.Text(s.last)), 0o644)
	case "json":
		return export.File(context.Background(), s.last, path)
	default:
		return fmt.Errorf("unknown report format %q", format)
	}
}

// SupportedEcosystems lists every collector the scanner knows about.
func (s *ScanService) SupportedEcosystems() []string {
	return extract.All()
}

// DeleteFolder removes a leftover extension folder that the report marked
// as not loaded. Guards: absolute path, no ".." segments, and it must look
// like an extension folder (holds a package.json) — this is not a general
// delete. A folder that is already gone is a success: between the scan and
// the click the editor may have cleaned it up itself.
func (s *ScanService) DeleteFolder(path string) error {
	if !filepath.IsAbs(path) || strings.Contains(path, "..") {
		return fmt.Errorf("invalid folder path: %s", path)
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil // already deleted
	}
	if _, err := os.Stat(filepath.Join(path, "package.json")); err != nil {
		return fmt.Errorf("not an extension folder: %s", path)
	}
	return os.RemoveAll(path)
}

// UninstallBinary deletes a Go tool binary from GOBIN (or GOPATH/bin, the
// same dir the collector scanned). Guarded to that directory only.
func (s *ScanService) UninstallBinary(path string) error {
	if !filepath.IsAbs(path) || strings.Contains(path, "..") {
		return fmt.Errorf("invalid binary path: %s", path)
	}
	gobin := os.Getenv("GOBIN")
	if gobin == "" {
		gopath := os.Getenv("GOPATH")
		if gopath == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			gopath = filepath.Join(home, "go")
		}
		gobin = filepath.Join(gopath, "bin")
	}
	if filepath.Dir(filepath.Clean(path)) != filepath.Clean(gobin) {
		return fmt.Errorf("only binaries in %s can be uninstalled from here", gobin)
	}
	if err := os.Remove(path); os.IsNotExist(err) {
		return nil // already gone
	}
	return nil
}

// Version returns the product version for the UI header.
func (s *ScanService) Version() string {
	return appversion.Version
}

// ConfigResult is what CreateConfig reports to the UI.
type ConfigResult struct {
	Path    string `json:"path"`
	Created bool   `json:"created"`
}

// CreateConfig writes the starter config where discovery looks and returns
// its path. An existing file is left untouched, with Created false.
func (s *ScanService) CreateConfig() (ConfigResult, error) {
	p, created, err := config.CreateDefault()
	if err != nil {
		return ConfigResult{}, err
	}
	return ConfigResult{Path: p, Created: created}, nil
}

// ResolveConfig returns the config file a Scan with this argument would use
// ("" = built-in defaults), so the UI can show it before scanning. It fails
// when the argument names a file that cannot be read.
func (s *ScanService) ResolveConfig(configPath string) (string, error) {
	p, _, err := config.Resolve(configPath)
	return p, err
}

func (s *ScanService) emit(phase, msg string) {
	if s.app != nil {
		s.app.Event.Emit("scan:progress", ScanProgress{Phase: phase, Message: msg})
	}
}

func (s *ScanService) emitProgress(stage, item string, done bool) {
	if s.app != nil {
		s.app.Event.Emit("scan:progress", ScanProgress{Phase: stage, Item: item, Done: done})
	}
}
