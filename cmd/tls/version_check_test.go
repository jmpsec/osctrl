package main

import (
	"errors"
	"net/http"
	"testing"
)

type countingTransport struct{ calls int }

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.calls++
	return nil, errors.New("offline")
}

// Air-gapped installs turn the startup version check off; it must then make
// no outbound request at all (issue #1303).
func TestCheckLatestReleaseGatedByFlag(t *testing.T) {
	rt := &countingTransport{}
	orig := http.DefaultClient.Transport
	http.DefaultClient.Transport = rt
	t.Cleanup(func() { http.DefaultClient.Transport = orig })

	checkLatestRelease(false)
	if rt.calls != 0 {
		t.Fatalf("disabled check made %d request(s), want 0", rt.calls)
	}
	checkLatestRelease(true)
	if rt.calls != 1 {
		t.Fatalf("enabled check made %d request(s), want 1", rt.calls)
	}
}

// versionCheck is a bool that defaults to true, so an omitted key must not
// silently turn the check off for existing YAML files.
func TestVersionCheckYAML(t *testing.T) {
	for _, tc := range []struct {
		name, line string
		want       bool
	}{
		{"omitted", "", true},
		{"explicit false", "  versionCheck: false\n", false},
		{"explicit true", "  versionCheck: true\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := "service:\n  auth: none\n" + tc.line + "db:\n  type: postgres\nredis:\n  host: 127.0.0.1\n"
			cfg, err := loadYAMLConfiguration(writeTempTLSConfig(t, body))
			if err != nil {
				t.Fatalf("loadYAMLConfiguration: %v", err)
			}
			if got := loadedYAMLToServiceParams(cfg, "x.yml").Service.VersionCheck; got != tc.want {
				t.Fatalf("Service.VersionCheck = %v, want %v", got, tc.want)
			}
		})
	}
}
