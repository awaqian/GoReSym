package goversion

import "testing"

func TestVersions(t *testing.T) {
	for _, tc := range []struct{ input, version, layout string }{
		{"go1.5", "1.5", "1.2"}, {"1.11.13", "1.11.13", "1.2"},
		{"go1.16.15", "1.16.15", "1.16"}, {"go1.19.2", "1.19.2", "1.18"},
		{"go1.26rc1", "1.26rc1", "1.20"}, {"devel go1.27-abcdef date", "1.27", "1.20"},
		{"go1.26.11", "1.26.11", "1.20"}, {"go1.27.4", "1.27.4", "1.20"},
		{"go1.27beta2", "1.27beta2", "1.20"}, {"go1.27rc1", "1.27rc1", "1.20"},
		{"devel go1.28-abcdef date", "1.28", "1.20"},
		{"1.28rc1", "1.28rc1", "1.20"}, {"go1.28-20261102-RC00", "1.28", "1.20"},
	} {
		t.Run(tc.input, func(t *testing.T) {
			version, minor, ok := Parse(tc.input)
			if !ok || version != tc.version || Layout(minor) != tc.layout {
				t.Fatalf("got %q, %d, %v", version, minor, ok)
			}
		})
	}
	for _, invalid := range []string{"", "1.1", "garbage", "1.20xyz", "1.20.1.2"} {
		if _, _, ok := Parse(invalid); ok {
			t.Errorf("accepted %q", invalid)
		}
	}
}
