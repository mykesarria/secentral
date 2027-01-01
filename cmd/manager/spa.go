package main

import (
	"bytes"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// embeddedSPA serves frontend assets and falls back to index.html for client-side
// routes such as /app/connections. Deterministic development asset names are
// revalidated instead of cached immutably so upgrades cannot pin an old UI.
func embeddedSPA(content fs.FS, fileServer http.Handler, basePath, indexPath string) http.Handler {
	basePath = "/" + strings.Trim(strings.TrimSpace(basePath), "/")
	indexPath = strings.TrimPrefix(path.Clean("/"+indexPath), "/")

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath := path.Clean(r.URL.Path)
		if requestPath != basePath && !strings.HasPrefix(requestPath, basePath+"/") {
			http.NotFound(w, r)
			return
		}

		embeddedPath := strings.TrimPrefix(requestPath, "/")
		if embeddedPath != indexPath {
			if info, err := fs.Stat(content, embeddedPath); err == nil && !info.IsDir() {
				if strings.Contains(embeddedPath, "/assets/") {
					// The current SECENTRAL build emits deterministic names such as
					// SecurityView.js. Marking those immutable for a year makes a
					// browser keep the previous release after an upgrade. Revalidate
					// assets until the build returns to content-hashed filenames.
					w.Header().Set("Cache-Control", "no-cache, must-revalidate")
				}
				fileServer.ServeHTTP(w, r)
				return
			}

			// Missing compiled resources must be a real 404. Returning index.html
			// here makes browsers reject JavaScript with a misleading text/html
			// MIME error and hides an incomplete frontend asset graph.
			staticPrefix := strings.TrimPrefix(basePath, "/") + "/"
			for _, directory := range []string{"assets/", "vendor/", "generated/"} {
				if strings.HasPrefix(embeddedPath, staticPrefix+directory) {
					http.NotFound(w, r)
					return
				}
			}
		}

		index, err := fs.ReadFile(content, indexPath)
		if err != nil {
			http.Error(w, "Vue interface is not built; run make frontend", http.StatusServiceUnavailable)
			return
		}
		info, err := fs.Stat(content, indexPath)
		if err != nil {
			http.Error(w, "Vue interface is not built; run make frontend", http.StatusServiceUnavailable)
			return
		}

		// http.FileServer intentionally redirects requests ending in
		// /index.html to ./ for canonical paths. A SPA fallback must instead
		// return the document directly, otherwise client-side routes receive a
		// 301 and the browser loses the requested route.
		w.Header().Set("Cache-Control", "no-store")
		http.ServeContent(w, r, path.Base(indexPath), info.ModTime(), bytes.NewReader(index))
	})
}
