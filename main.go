//go:build !cli

package main

import (
	"embed"
	"log"
	"os"
	"path/filepath"

	"github.com/devsec-audit/devsec-audit/internal/cli"
	"github.com/devsec-audit/devsec-audit/internal/console"
	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
)

//go:embed all:frontend/dist
var assets embed.FS

func init() {
	application.RegisterEvent[ScanProgress]("scan:progress")
}

func main() {
	// One binary, two entry points: with arguments it is the CLI, without
	// them it launches the desktop app.
	if len(os.Args) > 1 {
		cli.Execute()
		return
	}
	runGUI()
}

// windowSize is 42% wide and 96% tall of the primary screen's work area (the
// usable desktop, task bar excluded), with sane floors. It returns 0,0 when
// no screen is known yet.
// windowSize is 55% wide and 80% tall of the primary screen's work area (the
// usable desktop, task bar excluded), with sane floors. Percentages are
// scale-safe: Wails sizes in DIP and the OS scales, so the share of the
// screen stays the same at any display scaling. It returns 0,0 when no
// screen is known yet.
func windowSize(app *application.App) (int, int) {
	s := app.Screen.GetPrimary()
	if s == nil {
		return 0, 0
	}
	w, h := s.Size.Width, s.Size.Height
	if s.WorkArea.Width > 0 && s.WorkArea.Height > 0 {
		w, h = s.WorkArea.Width, s.WorkArea.Height
	}
	if w <= 0 || h <= 0 {
		return 0, 0
	}
	width, height := int(float64(w)*0.55), int(float64(h)*0.80)
	if width < 640 {
		width = 640
	}
	if height < 480 {
		height = 480
	}
	return width, height
}

func runGUI() {
	// Built as a console app so the CLI half works; drop the console for the
	// GUI (production Windows builds only, see internal/console).
	console.Hide()

	app := application.New(application.Options{
		Name:        "devsec-audit",
		Description: "Audit your dev machine for known CVEs",
		// Keep the WebView2 profile out of %APPDATA%\<exe-name>: the exe is
		// also a CLI, and a browser profile next to config data is noise.
		Windows: application.WindowsOptions{
			WebviewUserDataPath: filepath.Join(userCacheDir(), "devsec-audit", "WebView2"),
		},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(assets),
		},
	})

	// Inject the app instance into the service so it can emit events.
	app.RegisterService(application.NewService(NewScanService(app)))

	// Size the window to the display: 42% wide, 96% tall, centered. Screens
	// are not laid out until the app starts, so the initial numbers are just
	// a placeholder and ApplicationStarted resizes for real below.
	win := app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:           "devsec-audit",
		Width:           1100,
		Height:          720,
		MinWidth:        640,
		MinHeight:       480,
		InitialPosition: application.WindowCentered,
		URL:             "/",
	})
	app.Event.OnApplicationEvent(events.Common.ApplicationStarted, func(*application.ApplicationEvent) {
		if w, h := windowSize(app); w > 0 {
			win.SetSize(w, h)
			win.Center()
		}
	})

	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
