package dpkg

import (
	"os"
	"testing"
)

func TestParse(t *testing.T) {
	b, err := os.ReadFile("testdata/query.txt")
	if err != nil {
		t.Fatal(err)
	}
	pkgs := Parse(b)
	if len(pkgs) == 0 {
		t.Fatal("got no packages")
	}
	if pkgs[0].Name != "apt" || pkgs[0].Version != "2.8.4ubuntu0.1" || pkgs[0].Ecosystem != "dpkg" {
		t.Errorf("got %+v", pkgs[0])
	}
}

func TestParseCRLF(t *testing.T) {
	pkgs := Parse([]byte("curl\t8.5.0\r\njq\t1.7\r\n"))
	if len(pkgs) != 2 || pkgs[1].Version != "1.7" {
		t.Errorf("got %+v", pkgs)
	}
}
