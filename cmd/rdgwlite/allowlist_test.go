package main

import "testing"

func TestDirectTargetAllowed(t *testing.T) {
	policy := settings{directPolicy: "allowlist", directAllowlist: []string{"192.168.1.20", "pc01.corp.example", "2001:db8::1"}}
	cases := []struct {
		name string
		want bool
	}{
		{"192.168.1.20", true},
		{"PC01.CORP.EXAMPLE.", true},
		{"[2001:db8::1]", true},
		{"192.168.1.21", false},
		{"other.corp.example", false},
		{"192.168.1.20:3389", false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := policy.directTargetAllowed(test.name); got != test.want {
				t.Fatalf("directTargetAllowed(%q) = %v, want %v", test.name, got, test.want)
			}
		})
	}
	if !(settings{directPolicy: "any"}).directTargetAllowed("10.0.0.1") {
		t.Fatal("default any policy rejected an internal target")
	}
}
