package resource

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The package and its test issuer are a library for other programs: they import the standard library and go-jose only,
// no kit, no generated code and no SDK (REQ-CLIENT-060).
//
// verifies: REQ-CLIENT-060
func TestImportsOnlyTheStandardLibraryAndGoJOSE(t *testing.T) {
	allowed := map[string]bool{
		"github.com/go-jose/go-jose/v4":              true,
		"github.com/go-jose/go-jose/v4/cryptosigner": true,
	}
	for _, dir := range []string{".", "resourcetest"} {
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, f := range files {
			if f.IsDir() || !strings.HasSuffix(f.Name(), ".go") || strings.HasSuffix(f.Name(), "_test.go") {
				continue
			}
			n++
			file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, f.Name()), nil, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, im := range file.Imports {
				path, _ := strconv.Unquote(im.Path.Value)
				// The first element of a standard library path has no dot.
				first, _, _ := strings.Cut(path, "/")
				if strings.Contains(first, ".") && !allowed[path] {
					t.Errorf("%s/%s imports %s", dir, f.Name(), path)
				}
			}
		}
		if n == 0 {
			t.Fatalf("no file of %s was read", dir)
		}
	}
}
