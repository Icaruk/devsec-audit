package cache

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/devsec-audit/devsec-audit/internal/report"
	bolt "go.etcd.io/bbolt"
)

func open(t *testing.T, ttl time.Duration) *Cache {
	t.Helper()
	c, err := Open(filepath.Join(t.TempDir(), "sub", "cache.db"), ttl)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestPutGet(t *testing.T) {
	c := open(t, time.Hour)
	want := []report.Finding{{ID: "GHSA-1", Severity: report.SeverityHigh, Component: "pkg:npm/x@1"}}

	if _, ok := c.Get("ep|pkg:npm/x@1"); ok {
		t.Fatal("empty cache must miss")
	}
	if err := c.Put("ep|pkg:npm/x@1", want); err != nil {
		t.Fatal(err)
	}
	got, ok := c.Get("ep|pkg:npm/x@1")
	if !ok || len(got) != 1 || got[0].ID != "GHSA-1" {
		t.Fatalf("got %+v %v", got, ok)
	}
	// Keyed by endpoint too: the same purl elsewhere is a different answer.
	if _, ok := c.Get("other|pkg:npm/x@1"); ok {
		t.Error("a different endpoint must not hit")
	}
}

// "No findings" is an answer, not a miss, and survives the round trip.
func TestEmptyFindingsAreCached(t *testing.T) {
	c := open(t, time.Hour)
	if err := c.Put("ep|pkg:npm/clean@1", nil); err != nil {
		t.Fatal(err)
	}
	got, ok := c.Get("ep|pkg:npm/clean@1")
	if !ok || len(got) != 0 || got == nil {
		t.Fatalf("got %#v %v, want an empty non-nil slice", got, ok)
	}
}

// TTL is applied when reading: an entry written "too long ago" misses.
func TestExpiry(t *testing.T) {
	c := open(t, time.Hour)
	if err := c.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucket).Put([]byte("ep|old"), []byte(`{"at":"2020-01-01T00:00:00Z","findings":[]}`))
	}); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Get("ep|old"); ok {
		t.Error("an entry older than the TTL must miss")
	}
}

// ttl 0 disables the cache entirely: nothing is written, nothing is read.
func TestDisabled(t *testing.T) {
	c := open(t, 0)
	if err := c.Put("ep|k", []report.Finding{{ID: "X"}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Get("ep|k"); ok {
		t.Error("disabled cache must not hit")
	}
	var stored int
	_ = c.db.View(func(tx *bolt.Tx) error {
		stored = tx.Bucket(bucket).Stats().KeyN
		return nil
	})
	if stored != 0 {
		t.Errorf("disabled cache wrote %d keys", stored)
	}
}

// A nil Cache is usable: audit code should not need nil checks everywhere.
func TestNilCache(t *testing.T) {
	var c *Cache
	if _, ok := c.Get("k"); ok {
		t.Error("nil cache must miss")
	}
	if err := c.Put("k", nil); err != nil {
		t.Errorf("nil cache Put: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Errorf("nil cache Close: %v", err)
	}
}
