package mozilla

import (
	"os"
	"testing"
)

// Real MLBF attachments from mozilla/rust-cascade's own test data, with the
// answers their suite asserts: keys "this" and "that" are in, "other" is not.
func TestCascadeRealFixtures(t *testing.T) {
	cases := []struct {
		file     string
		inverted bool
	}{
		{"testdata/test_v2_sha256l32_mlbf", false},
		{"testdata/test_v2_sha256l32_salt_mlbf", false},
		{"testdata/test_v2_sha256l32_inverted_mlbf", true},
		{"testdata/test_v2_murmur_mlbf", false},
		{"testdata/test_v2_murmur_inverted_mlbf", true},
		{"testdata/test_v2_sha256ctr_salt_mlbf", false},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			b, err := os.ReadFile(tc.file)
			if err != nil {
				t.Fatal(err)
			}
			c, err := parseCascade(b)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if c == nil {
				t.Fatal("nil cascade")
			}
			for _, key := range []string{"this", "that"} {
				if !c.has([]byte(key)) {
					t.Errorf("%q should be in the filter", key)
				}
			}
			if c.has([]byte("other")) {
				t.Errorf("%q should not be in the filter", "other")
			}
			_ = tc.inverted
		})
	}
}

// The v1 fixture (murmur3) carries certificate keys from rust-cascade's
// suite; those byte vectors must keep matching.
func TestCascadeV1Murmur(t *testing.T) {
	b, err := os.ReadFile("testdata/test_v1_murmur_mlbf")
	if err != nil {
		t.Fatal(err)
	}
	c, err := parseCascade(b)
	if err != nil {
		t.Fatal(err)
	}
	revoked1 := []byte{
		0x2e, 0xb2, 0xd5, 0xa8, 0x60, 0xfe, 0x50, 0xe9, 0xc2, 0x42, 0x36, 0x85, 0x52, 0x98,
		0x01, 0x50, 0xe4, 0x5d, 0xb5, 0x32, 0x1a, 0x5b, 0x00, 0x5e, 0x26, 0xd6, 0x76, 0x25,
		0x3a, 0x40, 0x9b, 0xf5, 0x06, 0x2d, 0xf5, 0x68, 0xa0, 0x51, 0x31, 0x08, 0x20, 0xd7,
		0xec, 0x43, 0x27, 0xe1, 0xba, 0xfd,
	}
	revoked2 := []byte{
		0xf1, 0x1c, 0x3d, 0xd0, 0x48, 0xf7, 0x4e, 0xdb, 0x7c, 0x45, 0x19, 0x2b, 0x83, 0xe5,
		0x98, 0x0d, 0x2f, 0x67, 0xec, 0x84, 0xb4, 0xdd, 0xb9, 0x39, 0x6e, 0x33, 0xff, 0x51,
		0x73, 0xed, 0x69, 0x8f, 0x00, 0xd2, 0xe8, 0xf6, 0xaa, 0x80, 0x48, 0x1c, 0xd4,
	}
	valid := []byte{
		0x99, 0xfc, 0x9d, 0x40, 0xf1, 0xad, 0xb1, 0x63, 0x65, 0x61, 0xa6, 0x1d, 0x68, 0x3d,
		0x9e, 0xa6, 0xb4, 0x60, 0xc5, 0x7d, 0x0c, 0x75, 0xea, 0x00, 0xc3, 0x41, 0xb9, 0xdf,
		0xb9, 0x0b, 0x5f, 0x39, 0x0b, 0x77, 0x75, 0xf7, 0xaf, 0x9a, 0xe5, 0x42, 0x65, 0xc9,
		0xcd, 0x32, 0x57, 0x10, 0x77, 0x8e,
	}
	if !c.has(revoked1) || !c.has(revoked2) {
		t.Error("revoked certificates must be in the filter")
	}
	if c.has(valid) {
		t.Error("a valid certificate must not be in the filter")
	}
}

func TestCascadeRejectsGarbage(t *testing.T) {
	if _, err := parseCascade([]byte{0xff, 0xff, 0x00, 0x00}); err == nil {
		t.Error("unknown version must fail")
	}
	if _, err := parseCascade([]byte{0x02, 0x00, 0x00}); err == nil {
		t.Error("truncated header must fail")
	}
	if c, err := parseCascade(nil); err != nil || c != nil {
		t.Error("empty data means no filter, without error")
	}
}
