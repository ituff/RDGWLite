//go:build linux

package main

import "testing"

func TestSelectOpenWrtUpdate(t *testing.T) {
	asset := func(name string) githubAsset {
		return githubAsset{Name: name, BrowserDownloadURL: "https://github.com/ituff/RDGWLite/releases/download/v0.1.0/" + name}
	}
	releases := []githubRelease{
		{TagName: "v0.1.0-rc.2", Assets: []githubAsset{asset("luci-app-rdgwlite_0.1.0-rc.2-1_x86_64.ipk")}},
		{TagName: "v0.1.0-rc.5", Assets: []githubAsset{
			asset("luci-app-rdgwlite_0.1.0-rc.5-1_x86_64.ipk"),
			asset("luci-app-rdgwlite_0.1.0-rc.5-5_x86_64.ipk"),
			asset("luci-app-rdgwlite_0.1.0-rc.5-6_aarch64_generic.ipk"),
			asset("luci-app-rdgwlite_0.1.0-rc.5-invalid_x86_64.ipk"),
			{Name: "luci-app-rdgwlite_0.1.0-rc.5-9_x86_64.ipk", BrowserDownloadURL: "https://example.com/package.ipk"},
		}},
		{TagName: "v0.1.0-rc.6", Draft: true, Assets: []githubAsset{asset("luci-app-rdgwlite_0.1.0-rc.6-5_x86_64.ipk")}},
		{TagName: "v0.1.0-rc.7", Assets: []githubAsset{asset("luci-app-rdgwlite_0.1.0-rc.7-5_aarch64_generic.ipk")}},
	}
	info, err := selectOpenWrtUpdate(releases, "x86_64", "0.1.0-rc.3")
	if err != nil {
		t.Fatal(err)
	}
	if info.Version != "0.1.0-rc.5" || info.PackageName != "luci-app-rdgwlite_0.1.0-rc.5-5_x86_64.ipk" || !info.Available || info.CurrentAhead {
		t.Fatalf("unexpected update: %+v", info)
	}
	info, err = selectOpenWrtUpdate(releases, "x86_64", "0.1.0-rc.5")
	if err != nil || info.Available || info.CurrentAhead {
		t.Fatalf("installed latest release: %+v, %v", info, err)
	}
	info, err = selectOpenWrtUpdate(releases, "x86_64", "0.1.0-rc.8")
	if err != nil || info.Available || !info.CurrentAhead {
		t.Fatalf("installed newer release: %+v, %v", info, err)
	}
	if _, err := selectOpenWrtUpdate(releases, "unsupported", "0.1.0-rc.3"); err == nil {
		t.Fatal("expected an error when no package matches the architecture")
	}

	// New packages have no revision suffix; older releases remain readable.
	releases = append(releases,
		githubRelease{TagName: "v0.1.6", Assets: []githubAsset{asset("luci-app-rdgwlite_0.1.6-5_x86_64.ipk")}},
		githubRelease{TagName: "v0.1.7", Assets: []githubAsset{
			asset("luci-app-rdgwlite_0.1.7-5_x86_64.ipk"),
			asset("luci-app-rdgwlite_0.1.7_x86_64.ipk"),
		}},
	)
	info, err = selectOpenWrtUpdate(releases, "x86_64", "0.1.6")
	if err != nil || !info.Available || info.Version != "0.1.7" || info.PackageName != "luci-app-rdgwlite_0.1.7_x86_64.ipk" {
		t.Fatalf("unexpected revisionless update: %+v, %v", info, err)
	}
	info, err = selectOpenWrtUpdate(releases[:len(releases)-1], "x86_64", "0.1.5")
	if err != nil || !info.Available || info.PackageName != "luci-app-rdgwlite_0.1.6-5_x86_64.ipk" {
		t.Fatalf("unexpected legacy update: %+v, %v", info, err)
	}
}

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
