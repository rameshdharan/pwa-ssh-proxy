package webui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var distFS embed.FS

// FS returns the embedded built PWA filesystem rooted at dist/.
func FS() (fs.FS, error) {
	return fs.Sub(distFS, "dist")
}
