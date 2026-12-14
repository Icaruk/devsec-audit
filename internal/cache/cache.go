// Package cache is the local store for audit results: a bbolt DB (pure Go,
// no CGO) under the user cache dir. The point is that a second scan does not
// re-query what it asked a minute ago.
//
// Entries expire on READ, against a TTL given at Open. TTL 0 means "no
// cache": Get never hits and Put does nothing.
package cache

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/devsec-audit/devsec-audit/internal/report"
	bolt "go.etcd.io/bbolt"
)

// bucket holds responses keyed by "<endpoint>|<purl>".
var bucket = []byte("audit")

// entry is one cached response.
type entry struct {
	At       time.Time        `json:"at"`
	Findings []report.Finding `json:"findings"`
}

// Cache is a bbolt-backed, TTL'd store.
type Cache struct {
	db  *bolt.DB
	ttl time.Duration
}

// Open opens (or creates) the cache at path and declares its TTL.
func Open(path string, ttl time.Duration) (*Cache, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	// Timeout: another scan may hold the file; better to skip caching than
	// to hang.
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, err
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(bucket)
		return err
	}); err != nil {
		db.Close()
		return nil, err
	}
	return &Cache{db: db, ttl: ttl}, nil
}

// Get returns a cached response if one exists and is younger than the TTL.
func (c *Cache) Get(key string) ([]report.Finding, bool) {
	if c == nil || c.ttl <= 0 {
		return nil, false
	}
	var e entry
	err := c.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucket)
		if b == nil {
			return bolt.ErrBucketNotFound
		}
		raw := b.Get([]byte(key))
		if raw == nil {
			return bolt.ErrBucketNotFound
		}
		return json.Unmarshal(raw, &e)
	})
	if err != nil || time.Since(e.At) > c.ttl {
		return nil, false
	}
	return e.Findings, true
}

// Put stores a response. An audit that found nothing is cached too: "no
// advisories" is an answer worth reusing.
func (c *Cache) Put(key string, fs []report.Finding) error {
	if c == nil || c.ttl <= 0 {
		return nil
	}
	if fs == nil {
		fs = []report.Finding{}
	}
	raw, err := json.Marshal(entry{At: time.Now().UTC(), Findings: fs})
	if err != nil {
		return err
	}
	return c.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucket).Put([]byte(key), raw)
	})
}

// Close closes the database.
func (c *Cache) Close() error {
	if c == nil {
		return nil
	}
	return c.db.Close()
}
