// Package web holds the demo dashboard, embedded into the binary so the
// server never reads web content from disk.
package web

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"path"
	"strings"
)

//go:embed static
var files embed.FS

// Asset is a preloaded static file.
type Asset struct {
	Body        []byte
	ContentType string
	ETag        string
}

var contentTypes = map[string]string{
	".html": "text/html; charset=utf-8",
	".js":   "text/javascript; charset=utf-8",
	".css":  "text/css; charset=utf-8",
	".svg":  "image/svg+xml",
	".ico":  "image/x-icon",
	".txt":  "text/plain; charset=utf-8",
}

var assets = map[string]*Asset{}

func init() {
	err := fs.WalkDir(files, "static", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		ct, ok := contentTypes[path.Ext(p)]
		if !ok {
			return nil // unknown types are not served
		}
		body, err := files.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(body)
		assets[strings.TrimPrefix(p, "static/")] = &Asset{
			Body:        body,
			ContentType: ct,
			ETag:        `"` + hex.EncodeToString(sum[:12]) + `"`,
		}
		return nil
	})
	if err != nil {
		panic(err)
	}
}

// Lookup returns the asset with the given name (for example "app.js").
func Lookup(name string) (*Asset, bool) {
	a, ok := assets[name]
	return a, ok
}
