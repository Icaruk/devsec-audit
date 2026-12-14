package task

// Wire-up. This is the only place that knows the full list of collectors and
// audit sources. Adding one = a new package under internal/extract or
// internal/audit (pure parser + test), a New() line here, and its enums in
// config.schema.json.

import (
	"github.com/devsec-audit/devsec-audit/internal/audit"
	"github.com/devsec-audit/devsec-audit/internal/audit/eol"
	"github.com/devsec-audit/devsec-audit/internal/audit/github"
	"github.com/devsec-audit/devsec-audit/internal/audit/mozilla"
	"github.com/devsec-audit/devsec-audit/internal/audit/nvd"
	"github.com/devsec-audit/devsec-audit/internal/audit/osv"
	"github.com/devsec-audit/devsec-audit/internal/extract"
	"github.com/devsec-audit/devsec-audit/internal/extract/bun"
	"github.com/devsec-audit/devsec-audit/internal/extract/cargo"
	"github.com/devsec-audit/devsec-audit/internal/extract/composer"
	"github.com/devsec-audit/devsec-audit/internal/extract/dotnet"
	"github.com/devsec-audit/devsec-audit/internal/extract/dpkg"
	"github.com/devsec-audit/devsec-audit/internal/extract/firefox"
	"github.com/devsec-audit/devsec-audit/internal/extract/gem"
	gocollector "github.com/devsec-audit/devsec-audit/internal/extract/go"
	"github.com/devsec-audit/devsec-audit/internal/extract/mise"
	"github.com/devsec-audit/devsec-audit/internal/extract/npm"
	"github.com/devsec-audit/devsec-audit/internal/extract/pip"
	"github.com/devsec-audit/devsec-audit/internal/extract/pnpm"
	"github.com/devsec-audit/devsec-audit/internal/extract/stubs"
	"github.com/devsec-audit/devsec-audit/internal/extract/uv"
	"github.com/devsec-audit/devsec-audit/internal/extract/vscode"
)

// collectors lists every collector that exists on all platforms.
var collectors = []extract.Collector{
	npm.New(), pnpm.New(), bun.New(), vscode.New(),
	uv.New(), pip.New(), cargo.New(), gocollector.New(), dotnet.New(), mise.New(),
	gem.New(), composer.New(), dpkg.New(), firefox.New(),
}

// sources lists every audit source.
var sources = []audit.Source{osv.New(), github.New(), nvd.New(), mozilla.New(), eol.New()}

func init() {
	stubs.Register()
	for _, c := range append(collectors, platformCollectors()...) {
		extract.Register(c)
	}
	for _, s := range sources {
		audit.Register(s)
	}
}
