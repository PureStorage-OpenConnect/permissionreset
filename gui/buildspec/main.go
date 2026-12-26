package main

import (
	"context"
	"embed"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/menu"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
)

//go:embed all:frontend
var assets embed.FS

func main() {
	app := NewApp()

	appMenu := menu.NewMenu()
	appMenu.Append(menu.AppMenu())
	appMenu.Append(menu.EditMenu())

	err := wails.Run(&options.App{
		Title:     "build-spec",
		Width:     1400,
		Height:    900,
		MinWidth:  1100,
		MinHeight: 720,
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		Menu:       appMenu,
		Bind:       []interface{}{app},
		OnStartup:  app.startup,
		OnShutdown: app.shutdown,
		// Closing the window while an apply is mid-write would orphan a run
		// the operator did not ask to abandon, so the close is refused and the
		// frontend is told why. Every other time the window closes normally.
		// beginClose marks the app closing in the same decision, so no new
		// scan/preview/apply can claim the slot between an accepted close and
		// the process exit.
		OnBeforeClose: func(ctx context.Context) (prevent bool) {
			if app.beginClose() {
				id, _ := app.closeBlockedInfo()
				app.emit("app:close-blocked", CloseBlockedEvent{ID: id, Reason: "an apply is running; the window stays open until it finishes"})
				return true
			}
			return false
		},
		Windows: &windows.Options{
			WebviewIsTransparent: false,
		},
	})
	if err != nil {
		println("Error:", err.Error())
	}
}
