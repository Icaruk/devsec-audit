// Fixture: a Go tool whose only dependency is a module with a known
// advisory (golang.org/x/text < 0.3.3), so the go collector finds it.
package main

import (
	"fmt"

	"golang.org/x/text/unicode/norm"
)

func main() {
	fmt.Println(norm.NFC.String("devsec-audit"))
}
