//go:build linux

package main

import "testing"

func TestCompareUpdateVersions(t *testing.T) {
	cases := []struct {
		left, right string
		want        int
	}{
		{"0.1.0-rc.3", "0.1.0-rc.2", 1},
		{"0.1.0-rc.2", "0.1.0-rc.10", -1},
		{"0.1.0", "0.1.0-rc.10", 1},
		{"0.2.0-rc.1", "0.1.9", 1},
		{"0.1.0-rc.2", "0.1.0-rc.2", 0},
	}
	for _, test := range cases {
		if got := compareUpdateVersions(test.left, test.right); got != test.want {
			t.Errorf("compareUpdateVersions(%q, %q) = %d, want %d", test.left, test.right, got, test.want)
		}
	}
}

func TestReleaseChecksum(t *testing.T) {
	const sum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if got := releaseChecksum([]byte(sum+"  package.ipk\n"), "package.ipk"); got != sum {
		t.Fatalf("checksum = %q, want %q", got, sum)
	}
	if got := releaseChecksum([]byte(sum+"  other.ipk\n"), "package.ipk"); got != "" {
		t.Fatalf("unexpected checksum for different package: %q", got)
	}
}
