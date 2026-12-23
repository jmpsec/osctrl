package main

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/jmpsec/osctrl/pkg/version"
)

type countingTransport struct {
	calls int
	url   string
}

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.calls++
	c.url = r.URL.String()
	return nil, errors.New("offline")
}

// Air-gapped installs turn the startup version check off; it must then make
// no outbound request at all (issue #1303).
func TestCheckLatestReleaseGatedByFlag(t *testing.T) {
	rt := &countingTransport{}
	orig := http.DefaultClient.Transport
	http.DefaultClient.Transport = rt
	t.Cleanup(func() { http.DefaultClient.Transport = orig })

	const mirror = "https://mirror.internal/osctrl.json"
	checkLatestRelease(false, mirror)
	if rt.calls != 0 {
		t.Fatalf("disabled check made %d request(s), want 0", rt.calls)
	}
	checkLatestRelease(true, mirror)
	if rt.calls != 1 {
		t.Fatalf("enabled check made %d request(s), want 1", rt.calls)
	}
	if rt.url != mirror {
		t.Fatalf("check fetched %q, want %q", rt.url, mirror)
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

// The URL is settled at startup whether it came from a flag or a YAML file.
func TestVersionCheckURLAtStartup(t *testing.T) {
	const mirror = "http://mirror.internal:8080/osctrl.json"
	for _, tc := range []struct {
		name, url, want string
		wantErr         bool
	}{
		{"empty", "", version.VersionDataURL, false},
		{"mirror", mirror, mirror, false},
		{"relative", "/osctrl.json", "", true},
	} {
		check := func(t *testing.T, params *config.ServiceParameters) {
			t.Helper()
			orig := flagParams
			t.Cleanup(func() { flagParams = orig })
			flagParams = params
			err := cliAction(context.Background(), nil)
			if (err != nil) != tc.wantErr {
				t.Fatalf("cliAction error = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && flagParams.Service.VersionCheckURL != tc.want {
				t.Fatalf("Service.VersionCheckURL = %q, want %q", flagParams.Service.VersionCheckURL, tc.want)
			}
		}
		t.Run("flag "+tc.name, func(t *testing.T) {
			check(t, &config.ServiceParameters{Service: &config.YAMLConfigurationService{VersionCheckURL: tc.url}})
		})
		t.Run("yaml "+tc.name, func(t *testing.T) {
			line := ""
			if tc.url != "" {
				line = "  versionCheckURL: " + tc.url + "\n"
			}
			body := "service:\n  auth: none\n" + line + "db:\n  type: postgres\nredis:\n  host: 127.0.0.1\n"
			check(t, &config.ServiceParameters{ConfigFlag: true, ServiceConfigFile: writeTempTLSConfig(t, body)})
		})
	}
}
