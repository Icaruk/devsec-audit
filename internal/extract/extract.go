// Package extract is the core of the extract stage: the raw Package type,
// the Collector interface and the registry. It knows nothing about specific
// package managers. Each one is its own package under internal/extract/<eco>
// with a pure parser (Parse) next to its I/O (Collect); they are wired in
// internal/task/wire.go.
package extract

import (
	"context"
	"sort"
	"sync"
)

// Package is a raw package as found by a collector, before normalization.
type Package struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem"`
	Namespace string `json:"namespace,omitempty"` // purl namespace (distro for OS packages)
	Source    string `json:"source,omitempty"`
	Repo      string `json:"repo,omitempty"`     // source repository, when the manifest declares one
	Installed *bool  `json:"installed,omitempty"` // nil = unknown; false = on disk but not active in its manager
}

// Collector gathers installed packages for one ecosystem.
type Collector interface {
	Ecosystem() string
	Collect(ctx context.Context) ([]Package, error)
}

var (
	mu       sync.RWMutex
	registry = map[string]Collector{}
)

// Register adds a collector, keyed by its ecosystem id.
func Register(c Collector) {
	mu.Lock()
	defer mu.Unlock()
	registry[c.Ecosystem()] = c
}

// RegisterStub reserves an ecosystem id that has no collector yet, so it
// shows up in listings and the config schema.
func RegisterStub(ecosystem string) {
	Register(stub{eco: ecosystem})
}

// Get returns the collector for an ecosystem id, or nil if unknown.
func Get(ecosystem string) Collector {
	mu.RLock()
	defer mu.RUnlock()
	return registry[ecosystem]
}

// All returns every registered ecosystem id, sorted.
func All() []string {
	mu.RLock()
	defer mu.RUnlock()
	ids := make([]string, 0, len(registry))
	for id := range registry {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

type stub struct{ eco string }

func (s stub) Ecosystem() string                          { return s.eco }
func (s stub) Collect(context.Context) ([]Package, error) { return nil, nil }
