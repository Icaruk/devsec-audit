package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateClean(t *testing.T) {
	if errs := Validate(template); len(errs) != 0 {
		t.Errorf("the embedded template must validate clean, got: %v", errs)
	}
}

func TestValidateSyntaxError(t *testing.T) {
	errs := Validate([]byte("extract: [unclosed"))
	if len(errs) == 0 {
		t.Fatal("want a syntax error")
	}
}

func TestValidateUnknownProperty(t *testing.T) {
	errs := Validate([]byte("nope: true"))
	if len(errs) == 0 {
		t.Fatal("want an error for the unknown key")
	}
}

func TestValidateUnknownEcosystem(t *testing.T) {
	errs := Validate([]byte("extract:\n  ecosystems: [npm, notapackage]"))
	joined := strings.Join(errs, "\n")
	if len(errs) == 0 || !strings.Contains(joined, "must be one of the following") {
		t.Fatalf("want an enum error for the unknown ecosystem, got: %v", errs)
	}
}

func TestValidateBadTTL(t *testing.T) {
	errs := Validate([]byte("cache:\n  ttl: 24 horas"))
	joined := strings.Join(errs, "\n")
	if len(errs) == 0 || !strings.Contains(joined, "cache.ttl") || !strings.Contains(joined, "unknown unit") {
		t.Fatalf("want a cache.ttl error, got: %v", errs)
	}
}

// WriteFile is what the GUI's Save uses: it must refuse to touch the file
// when the content has problems.
func TestWriteFileRefusesInvalid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	err := WriteFile(path, []byte("nope: true"))
	if err == nil {
		t.Fatal("want an error")
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Error("the file must not be created on validation failure")
	}
}

func TestWriteFileRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "config.yaml")
	if err := WriteFile(path, template); err != nil {
		t.Fatal(err)
	}
	if errs := Validate(template); len(errs) != 0 {
		t.Fatalf("the template must validate clean, got: %v", errs)
	}
}
