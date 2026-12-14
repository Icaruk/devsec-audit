package eol

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/devsec-audit/devsec-audit/internal/sbom"
)

// testdata/golang.json: the real endoflife.date response for the golang
// product. Cycle 1.27 is supported; older cycles carry an EOL date.
func realCycles(t *testing.T) []cycle {
	t.Helper()
	b, err := os.ReadFile("testdata/golang.json")
	if err != nil {
		t.Fatal(err)
	}
	var cycles []cycle
	if json.Unmarshal(b, &cycles) != nil {
		t.Fatal("fixture is not valid JSON")
	}
	return cycles
}

func TestEolDateFor(t *testing.T) {
	cycles := realCycles(t)
	if date, ok := eolDateFor(cycles, "1.27.4"); ok || date != "" {
		t.Errorf("1.27.4 is a supported cycle, got eol=%q ok=%v", date, ok)
	}
	if date, ok := eolDateFor(cycles, "1.21.0"); !ok || date == "" {
		t.Errorf("1.21.0 must map to a dead cycle, got eol=%q ok=%v", date, ok)
	}
	if _, ok := eolDateFor(cycles, "9.9.9"); ok {
		t.Error("unknown version must not match any cycle")
	}
}

// Only runtime components are judged (mise runtimes and the Go toolchain);
// an EOL cycle produces exactly one finding per product.
func TestAuditFlagsEolRuntimes(t *testing.T) {
	cyclesJSON, err := os.ReadFile("testdata/golang.json")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(cyclesJSON) // served for every product: fixture is golang's
	}))
	t.Cleanup(srv.Close)

	bom := &sbom.SBOM{Components: []sbom.Component{
		{Name: "stdlib", Version: "1.21.0", Ecosystem: "go", PURL: "pkg:golang/stdlib@1.21.0"},
		{Name: "minimist", Version: "0.2.1", Ecosystem: "npm", PURL: "pkg:npm/minimist@0.2.1"},
		{Name: "goreleaser", Version: "2.0.0", Ecosystem: "mise", PURL: "pkg:generic/goreleaser@2.0.0"},
	}}
	res, err := Source{Client: srv.Client()}.Audit(t.Context(), bom)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].ID != "EOL-golang" ||
		res.Findings[0].Component != "pkg:golang/stdlib@1.21.0" {
		t.Fatalf("got %+v, want one EOL-golang finding on the stdlib", res.Findings)
	}
}
