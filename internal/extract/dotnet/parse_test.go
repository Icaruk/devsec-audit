package dotnet

import (
	"os"
	"testing"
)

// Real output: `dotnet tool list` in a .NET 8 SDK container with a local
// tool installed. It has the extra Manifest column local listings add.
func TestParseLocalTools(t *testing.T) {
	b, err := os.ReadFile("testdata/list.txt")
	if err != nil {
		t.Fatal(err)
	}
	pkgs := Parse(b)
	if len(pkgs) != 1 {
		t.Fatalf("got %d packages, want 1: %+v", len(pkgs), pkgs)
	}
	if pkgs[0].Name != "dotnet-sonarscanner" || pkgs[0].Version != "12.1.0" || pkgs[0].Ecosystem != "dotnet" {
		t.Errorf("got %+v", pkgs[0])
	}
}

// Global listings (the collector's command) have no Manifest column.
func TestParseGlobalFormat(t *testing.T) {
	out := "\nPackage Id          Version      Commands\n" +
		"--------------------------------------------------\n" +
		"dotnet-ef           8.0.11       dotnet-ef\n" +
		"dotnet-outdated     4.6.0        dotnet-outdated\n\n"
	pkgs := Parse([]byte(out))
	if len(pkgs) != 2 || pkgs[0].Version != "8.0.11" || pkgs[1].Name != "dotnet-outdated" {
		t.Errorf("got %+v", pkgs)
	}
}

func TestParseEmpty(t *testing.T) {
	if pkgs := Parse([]byte("Package Id      Version      Commands\n------\n")); pkgs != nil {
		t.Errorf("got %+v, want nil", pkgs)
	}
}

// Error output must not become packages: a version starts with a digit.
func TestParseErrorOutput(t *testing.T) {
	out := "Try 'mkdir --help' for more information.\nmkdir: missing operand\nLearn about SDK resolution:\nhttps://aka.ms/dotnet/sdk-not-found\n"
	if pkgs := Parse([]byte(out)); pkgs != nil {
		t.Errorf("got %+v, want nil", pkgs)
	}
}
