package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestEmbeddedSPAServesAssetAndRouteFallback(t *testing.T) {
	content := make(fstest.MapFS)
	content["app/index.html"] = &fstest.MapFile{Data: []byte("<main>vue</main>")}
	content["app/assets/app.js"] = &fstest.MapFile{Data: []byte("console.log('vue')")}
	content["dashboard.html"] = &fstest.MapFile{Data: []byte("legacy")}
	content["app/assets/style.css"] = &fstest.MapFile{Data: []byte("body{}")}
	fileServer := http.FileServer(http.FS(content))
	handler := embeddedSPA(content, fileServer, "/app", "app/index.html")

	tests := []struct {
		name        string
		target      string
		wantStatus  int
		wantBody    string
		wantCaching string
	}{
		{
			name:        "client route receives index",
			target:      "/app/connections",
			wantStatus:  http.StatusOK,
			wantBody:    "<main>vue</main>",
			wantCaching: "no-store",
		},
		{
			name:        "base path receives index",
			target:      "/app",
			wantStatus:  http.StatusOK,
			wantBody:    "<main>vue</main>",
			wantCaching: "no-store",
		},
		{
			name:        "trailing slash receives index",
			target:      "/app/",
			wantStatus:  http.StatusOK,
			wantBody:    "<main>vue</main>",
			wantCaching: "no-store",
		},
		{
			name:        "index path does not redirect",
			target:      "/app/index.html",
			wantStatus:  http.StatusOK,
			wantBody:    "<main>vue</main>",
			wantCaching: "no-store",
		},
		{
			name:        "deterministic asset is revalidated",
			target:      "/app/assets/app.js",
			wantStatus:  http.StatusOK,
			wantBody:    "console.log('vue')",
			wantCaching: "no-cache, must-revalidate",
		},
		{
			name:       "outside base path is rejected",
			target:     "/dashboard",
			wantStatus: http.StatusNotFound,
			wantBody:   "404 page not found",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.target, nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)

			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d", response.Code, test.wantStatus)
			}
			if body := response.Body.String(); body != test.wantBody && body != test.wantBody+"\n" {
				t.Fatalf("body = %q, want %q", body, test.wantBody)
			}
			if got := response.Header().Get("Cache-Control"); got != test.wantCaching {
				t.Fatalf("cache-control = %q, want %q", got, test.wantCaching)
			}
			if location := response.Header().Get("Location"); location != "" {
				t.Fatalf("unexpected redirect location %q", location)
			}
		})
	}
}

func TestEmbeddedSPAReturnsUnavailableBeforeFrontendBuild(t *testing.T) {
	content := fstest.MapFS{"dashboard.html": {Data: []byte("legacy")}}
	fileServer := http.FileServer(http.FS(content))
	handler := embeddedSPA(content, fileServer, "/app", "app/index.html")
	request := httptest.NewRequest(http.MethodGet, "/app", nil)
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
}

func TestEmbeddedSPAMissingStaticAssetReturnsNotFound(t *testing.T) {
	content := fstest.MapFS{
		"app/index.html": &fstest.MapFile{Data: []byte("<html>vue</html>")},
	}
	fileServer := http.FileServer(http.FS(content))
	handler := embeddedSPA(content, fileServer, "/app", "app/index.html")

	for _, target := range []string{
		"/app/assets/missing.js",
		"/app/vendor/missing.css",
		"/app/generated/missing.js",
	} {
		request := httptest.NewRequest(http.MethodGet, target, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusNotFound {
			t.Fatalf("%s status = %d, want 404", target, response.Code)
		}
		if strings.Contains(response.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("%s returned the SPA document for a missing static asset", target)
		}
	}
}
