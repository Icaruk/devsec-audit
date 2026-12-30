// Package apps collects the GUI applications whose upstream publishes a
// version feed this tool can read (browsers via Google versionhistory and
// Mozilla product-details, OSS apps via their repository tags). The rule
// is inventory only what can be audited: an app that is not in the
// catalog is not inventoried at all.
//
// Identification per OS: Windows reads the registry's Uninstall keys
// (the same list winget and "Apps & features" use): every drive, every
// install type, DisplayVersion included. macOS reads the bundle's
// Info.plist (CFBundleIdentifier + CFBundleShortVersionString). Linux is
// a no-op: GUI apps there arrive through the package manager (dpkg/rpm),
// whose distro feeds already audit them.
package apps

import (
	"context"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the apps collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "apps" }

// App is one catalog entry: the audit source keys the feed on Name, the
// collector matches installations by registry display name (Windows) or
// bundle id (macOS).
type App struct {
	Name         string
	WindowsNames []string // registry DisplayName, e.g. "Google Chrome"
	BundleIDs    []string // macOS: e.g. com.google.Chrome
}

// Catalog lists every app with a verified feed. Sorted by name for
// deterministic output.
var Catalog = []App{
	{Name: "brave", WindowsNames: []string{"Brave"}, BundleIDs: []string{"com.brave.Browser"}},
	{Name: "chrome", WindowsNames: []string{"Google Chrome"}, BundleIDs: []string{"com.google.Chrome"}},
	{Name: "firefox", WindowsNames: []string{"Mozilla Firefox"}, BundleIDs: []string{"org.mozilla.firefox"}},
	{Name: "obs", WindowsNames: []string{"OBS Studio"}, BundleIDs: []string{"net.obsproject.obs-studio"}},
}

// Collect gathers every catalog app installed on this machine.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	return collectApps(), nil
}

// pkg builds the collector output for one found app. Namespace "apps"
// keeps the generic purl readable: pkg:generic/apps/chrome@159.0.
func pkg(name, version, source string) extract.Package {
	return extract.Package{Name: name, Version: version, Ecosystem: "apps", Namespace: "apps", Source: source}
}
