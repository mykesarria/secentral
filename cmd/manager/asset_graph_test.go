package main

import (
	"io/fs"
	"path"
	"regexp"
	"strings"
	"testing"
)

var relativeModuleReference = regexp.MustCompile(`(from|import\()\s*["'](\./[^"']+)["']`)

func TestEmbeddedFrontendModuleGraphIsComplete(t *testing.T) {
	modules, err := fs.Glob(webFS, "web/app/assets/*.js")
	if err != nil {
		t.Fatal(err)
	}
	if len(modules) == 0 {
		t.Fatal("no embedded frontend modules found")
	}

	for _, module := range modules {
		data, err := fs.ReadFile(webFS, module)
		if err != nil {
			t.Fatalf("read %s: %v", module, err)
		}
		for _, match := range relativeModuleReference.FindAllStringSubmatch(string(data), -1) {
			// Browser module specifiers may carry a query/hash solely for cache
			// busting (for example ./SecurityView.js?v=build-id). The embedded
			// filesystem contains the resource path, not the URL suffix, so validate
			// the filesystem portion only.
			reference := match[2]
			if index := strings.IndexAny(reference, "?#"); index >= 0 {
				reference = reference[:index]
			}
			candidate := path.Clean(path.Join(path.Dir(module), strings.TrimPrefix(reference, "./")))
			info, statErr := fs.Stat(webFS, candidate)
			if statErr != nil || info.IsDir() {
				t.Errorf("%s imports missing embedded module %s", module, candidate)
			}
		}
	}
}
