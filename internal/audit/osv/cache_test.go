package osv

import (
	"context"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devsec-audit/devsec-audit/internal/cache"
	"github.com/devsec-audit/devsec-audit/internal/sbom"
)

// The whole point of the cache: the second scan asks nothing and returns the
// same findings.
func TestAuditUsesCache(t *testing.T) {
	srv, requests := fake(t)
	c, err := cache.Open(filepath.Join(t.TempDir(), "cache.db"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	bom := &sbom.SBOM{Components: []sbom.Component{
		{Name: "minimist", Version: "0.2.1", PURL: "pkg:npm/minimist@0.2.1"},
	}}
	src := Source{Endpoint: srv.URL, Cache: c}

	first, err := src.Audit(context.Background(), bom)
	if err != nil {
		t.Fatal(err)
	}
	afterFirst := atomic.LoadInt64(requests)
	if afterFirst != 1 {
		t.Fatalf("first audit made %d requests, want 1", afterFirst)
	}

	second, err := src.Audit(context.Background(), bom)
	if err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt64(requests); got != afterFirst {
		t.Errorf("second audit made %d requests (total), want %d: it re-queried", got, afterFirst)
	}
	if !reflect.DeepEqual(first, second) {
		t.Errorf("cached findings differ:\nfirst  %+v\nsecond %+v", first, second)
	}
}

// TTL 0 means no cache: every audit queries.
func TestAuditWithoutCache(t *testing.T) {
	srv, requests := fake(t)
	c, err := cache.Open(filepath.Join(t.TempDir(), "cache.db"), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	bom := &sbom.SBOM{Components: []sbom.Component{
		{Name: "minimist", Version: "0.2.1", PURL: "pkg:npm/minimist@0.2.1"},
	}}
	src := Source{Endpoint: srv.URL, Cache: c}
	if _, err := src.Audit(context.Background(), bom); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Audit(context.Background(), bom); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt64(requests); got != 2 {
		t.Errorf("got %d requests, want 2 (cache disabled)", got)
	}
}
