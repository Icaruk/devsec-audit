// Package container holds the integration test: scan a running test
// container and assert the result its Containerfile should produce.
//
// The test itself is behind the `container` build tag and needs Kiri with
// the image already built; run it with `task test:container`. This file only
// exists so the package is part of the module and `go build`/`go vet` see it
// like any other package.
package container
