//go:build !cli

package main

import "testing"

func TestUpdateCommand(t *testing.T) {
	cases := []struct {
		eco, name, repo, want string
	}{
		{"go", "golang.org/x/crypto", "github.com/goreleaser/goreleaser/v2", ""}, // not manager-owned: manual update
		{"go", "x", "", ""},         // no main module known: no command
		{"vscode", "biomejs.biome", "", ""}, // `code` CLI not guaranteed on PATH
		{"npm", "typescript", "", "npm install -g typescript@latest"},
		{"winget", "x", "", ""}, // not updatable here
	}
	for _, tc := range cases {
		if got := updateCommand(tc.eco, tc.name, tc.repo); got != tc.want {
			t.Errorf("updateCommand(%q, %q, %q) = %q, want %q", tc.eco, tc.name, tc.repo, got, tc.want)
		}
	}
}
