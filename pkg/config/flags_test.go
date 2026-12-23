package config

import (
	"strings"
	"testing"
	"time"

	"github.com/jmpsec/osctrl/pkg/version"
	"github.com/urfave/cli/v3"
)

func TestServicePostureEnabledFlagDefaultsOff(t *testing.T) {
	params := &ServiceParameters{Service: &YAMLConfigurationService{}}
	flags := initServiceFlags(params)

	if params.Service.PostureEnabled {
		t.Fatalf("posture enabled default: got true want false")
	}

	var postureFlag *cli.BoolFlag
	for _, flag := range flags {
		if f, ok := flag.(*cli.BoolFlag); ok && f.Name == "posture-enabled" {
			postureFlag = f
			break
		}
	}
	if postureFlag == nil {
		t.Fatalf("missing posture-enabled service flag")
	}
	if postureFlag.Value {
		t.Fatalf("posture-enabled flag default: got true want false")
	}
	if postureFlag.Destination != &params.Service.PostureEnabled {
		t.Fatalf("posture-enabled flag destination does not wire Service.PostureEnabled")
	}
}

func TestServiceConfigEnabledFlagDefaultsOff(t *testing.T) {
	params := &ServiceParameters{Service: &YAMLConfigurationService{}}
	flags := initServiceFlags(params)

	if params.Service.ServiceConfigEnabled {
		t.Fatalf("service config enabled default: got true want false")
	}

	var found *cli.BoolFlag
	for _, flag := range flags {
		if f, ok := flag.(*cli.BoolFlag); ok && f.Name == "service-config-enabled" {
			found = f
			break
		}
	}
	if found == nil {
		t.Fatalf("missing service-config-enabled service flag")
	}
	if found.Value {
		t.Fatalf("service-config-enabled flag default: got true want false")
	}
	if found.Destination != &params.Service.ServiceConfigEnabled {
		t.Fatalf("service-config-enabled flag destination does not wire Service.ServiceConfigEnabled")
	}
}

func TestServiceAlertsEnabledFlagDefaultsOff(t *testing.T) {
	params := &ServiceParameters{Service: &YAMLConfigurationService{}}
	flags := initServiceFlags(params)

	if params.Service.AlertsEnabled {
		t.Fatalf("alerts enabled default: got true want false")
	}

	var found *cli.BoolFlag
	for _, flag := range flags {
		if f, ok := flag.(*cli.BoolFlag); ok && f.Name == "alerts-enabled" {
			found = f
			break
		}
	}
	if found == nil {
		t.Fatalf("missing alerts-enabled service flag")
	}
	if found.Value {
		t.Fatalf("alerts-enabled flag default: got true want false")
	}
	if found.Destination != &params.Service.AlertsEnabled {
		t.Fatalf("alerts-enabled flag destination does not wire Service.AlertsEnabled")
	}
}

func TestOsqueryAcceleratedFlagDefaultsOff(t *testing.T) {
	params := &ServiceParameters{Osquery: &YAMLConfigurationOsquery{}}
	flags := initOsqueryFlags(params)

	if params.Osquery.Accelerated {
		t.Fatalf("accelerated osquery default: got true want false")
	}

	var acceleratedFlag *cli.BoolFlag
	for _, flag := range flags {
		if f, ok := flag.(*cli.BoolFlag); ok && f.Name == "osquery-accelerated" {
			acceleratedFlag = f
			break
		}
	}
	if acceleratedFlag == nil {
		t.Fatalf("missing osquery-accelerated flag")
	}
	if acceleratedFlag.Value {
		t.Fatalf("osquery-accelerated flag default: got true want false")
	}
	if acceleratedFlag.Destination != &params.Osquery.Accelerated {
		t.Fatalf("osquery-accelerated flag destination does not wire Osquery.Accelerated")
	}
}

func TestOsqueryFileExplorerFlagDefaultsOff(t *testing.T) {
	params := &ServiceParameters{Osquery: &YAMLConfigurationOsquery{}}
	flags := initOsqueryFlags(params)

	if params.Osquery.FileExplorer {
		t.Fatalf("file explorer osquery default: got true want false")
	}

	var fileExplorerFlag *cli.BoolFlag
	for _, flag := range flags {
		if f, ok := flag.(*cli.BoolFlag); ok && f.Name == "osquery-file-explorer" {
			fileExplorerFlag = f
			break
		}
	}
	if fileExplorerFlag == nil {
		t.Fatalf("missing osquery-file-explorer flag")
	}
	if fileExplorerFlag.Value {
		t.Fatalf("osquery-file-explorer flag default: got true want false")
	}
	if fileExplorerFlag.Destination != &params.Osquery.FileExplorer {
		t.Fatalf("osquery-file-explorer flag destination does not wire Osquery.FileExplorer")
	}
}

func TestOsqueryConsoleFlagDefaultsOff(t *testing.T) {
	params := &ServiceParameters{Osquery: &YAMLConfigurationOsquery{}}
	flags := initOsqueryFlags(params)

	if params.Osquery.Console {
		t.Fatalf("console osquery default: got true want false")
	}

	var consoleFlag *cli.BoolFlag
	for _, flag := range flags {
		if f, ok := flag.(*cli.BoolFlag); ok && f.Name == "osquery-console" {
			consoleFlag = f
			break
		}
	}
	if consoleFlag == nil {
		t.Fatalf("missing osquery-console flag")
	}
	if consoleFlag.Value {
		t.Fatalf("osquery-console flag default: got true want false")
	}
	if consoleFlag.Destination != &params.Osquery.Console {
		t.Fatalf("osquery-console flag destination does not wire Osquery.Console")
	}
}

func TestRateLimitFlagsWireDefaults(t *testing.T) {
	params := &ServiceParameters{}
	flags := initRateLimitFlags(params, ServiceAPI)

	if params.RateLimits == nil {
		t.Fatal("rate limits were not initialized")
	}
	if params.RateLimits.Login.Burst != 10 {
		t.Fatalf("login burst default: got %d want 10", params.RateLimits.Login.Burst)
	}
	if params.RateLimits.ServiceConfigApply.Period != 10*time.Minute {
		t.Fatalf("service-config apply period default: got %s want 10m", params.RateLimits.ServiceConfigApply.Period)
	}

	var loginBurst *cli.IntFlag
	for _, flag := range flags {
		if f, ok := flag.(*cli.IntFlag); ok && f.Name == "rate-limit-login-burst" {
			loginBurst = f
			break
		}
	}
	if loginBurst == nil {
		t.Fatal("missing login burst rate-limit flag")
	}
	if loginBurst.Destination != &params.RateLimits.Login.Burst {
		t.Fatal("login burst flag destination does not wire RateLimits.Login.Burst")
	}
}

func TestServiceHealthEnabledFlagDefaultsOff(t *testing.T) {
	params := &ServiceParameters{Service: &YAMLConfigurationService{}}
	flags := initServiceFlags(params)
	if params.Service.HealthEnabled {
		t.Fatal("health must be disabled by default: it creates a table and writes heartbeats")
	}
	var found bool
	for _, flag := range flags {
		if f, ok := flag.(*cli.BoolFlag); ok && f.Name == "health-enabled" {
			found = true
			if f.Value {
				t.Fatal("health-enabled flag default: got true want false")
			}
		}
	}
	if !found {
		t.Fatal("missing health-enabled service flag")
	}
}

func TestServiceVulnEnabledFlagDefaultsOff(t *testing.T) {
	params := &ServiceParameters{Service: &YAMLConfigurationService{}}
	flags := initServiceFlags(params)

	var vulnFlag *cli.BoolFlag
	for _, flag := range flags {
		if f, ok := flag.(*cli.BoolFlag); ok && f.Name == "vuln-enabled" {
			vulnFlag = f
			break
		}
	}
	if vulnFlag == nil {
		t.Fatal("missing vuln-enabled service flag")
	}
	if vulnFlag.Value {
		t.Fatal("vuln-enabled flag default: got true want false")
	}
	if vulnFlag.Destination != &params.Service.VulnEnabled {
		t.Fatal("vuln-enabled flag destination does not wire Service.VulnEnabled")
	}
}

func TestServiceSantaEnabledFlagDefaultsOff(t *testing.T) {
	params := &ServiceParameters{Service: &YAMLConfigurationService{}}
	flags := initServiceFlags(params)

	var f *cli.BoolFlag
	for _, flag := range flags {
		if bf, ok := flag.(*cli.BoolFlag); ok && bf.Name == "santa-enabled" {
			f = bf
			break
		}
	}
	if f == nil {
		t.Fatal("missing santa-enabled service flag")
	}
	if f.Value {
		t.Fatal("santa-enabled flag default: got true want false")
	}
	if f.Destination != &params.Service.SantaEnabled {
		t.Fatal("santa-enabled flag destination does not wire Service.SantaEnabled")
	}
}

// Feed settings only mean something to the API worker, so they live in
// initVulnFlags, which only InitAPIFlags includes.
func TestVulnFeedFlags(t *testing.T) {
	params := &ServiceParameters{Service: &YAMLConfigurationService{}}
	names := map[string]bool{}
	for _, f := range initVulnFlags(params) {
		names[f.Names()[0]] = true
	}
	for _, want := range []string{"vuln-osv-url", "vuln-kev-url", "vuln-ecosystems", "vuln-sync-hours", "vuln-retention-days", "vuln-max-download-mb", "vuln-nvd-enabled", "vuln-nvd-url", "vuln-nvd-api-key"} {
		if !names[want] {
			t.Errorf("missing --%s", want)
		}
	}
	for _, f := range initServiceFlags(params) {
		if f.Names()[0] == "vuln-osv-url" {
			t.Fatal("feed flags must not be shared with osctrl-tls")
		}
	}
}

// Risk checks only run in osctrl-api, so their flags (and secrets) must not
// reach osctrl-tls.
func TestSantaRiskFlags(t *testing.T) {
	params := &ServiceParameters{Service: &YAMLConfigurationService{}}
	names := map[string]bool{}
	for _, f := range initSantaRiskFlags(params) {
		names[f.Names()[0]] = true
	}
	for _, want := range []string{"santa-virustotal-key", "santa-virustotal-threshold", "santa-risk-webhook-url", "santa-risk-webhook-secret", "santa-risk-ttl-hours", "santa-risk-timeout-seconds"} {
		if !names[want] {
			t.Errorf("missing --%s", want)
		}
	}
	// initServiceFlags is shared with osctrl-tls.
	for _, f := range initServiceFlags(params) {
		if strings.HasPrefix(f.Names()[0], "santa-risk") || strings.HasPrefix(f.Names()[0], "santa-virustotal") {
			t.Fatalf("--%s must not be shared with osctrl-tls", f.Names()[0])
		}
	}
}

func TestVulnNVDFlagDefaultsOff(t *testing.T) {
	params := &ServiceParameters{Service: &YAMLConfigurationService{}}
	for _, flag := range initVulnFlags(params) {
		if f, ok := flag.(*cli.BoolFlag); ok && f.Name == "vuln-nvd-enabled" {
			if f.Value {
				t.Fatal("vuln-nvd-enabled flag default: got true want false")
			}
			if f.Destination != &params.Service.VulnNVDEnabled {
				t.Fatal("vuln-nvd-enabled flag destination does not wire Service.VulnNVDEnabled")
			}
			return
		}
	}
	t.Fatal("missing vuln-nvd-enabled flag")
}

func TestTLSRateLimitFlagsIncludeOsctrld(t *testing.T) {
	params := &ServiceParameters{}
	flags := initRateLimitFlags(params, ServiceTLS)
	want := map[string]*int{
		"rate-limit-enroll-burst":           &params.RateLimits.Enroll.Burst,
		"rate-limit-osctrld-auth-burst":     &params.RateLimits.OsctrldAuth.Burst,
		"rate-limit-osctrld-burst":          &params.RateLimits.Osctrld.Burst,
		"rate-limit-osctrld-download-burst": &params.RateLimits.OsctrldDownload.Burst,
	}
	for _, flag := range flags {
		if f, ok := flag.(*cli.IntFlag); ok {
			if dest, ok := want[f.Name]; ok {
				if f.Destination != dest {
					t.Errorf("%s has wrong destination", f.Name)
				}
				delete(want, f.Name)
			}
		}
	}
	for name := range want {
		t.Errorf("missing flag %s", name)
	}
}

func TestServiceBaselineEnabledFlagDefaultsOff(t *testing.T) {
	params := &ServiceParameters{Service: &YAMLConfigurationService{}}
	flags := initServiceFlags(params)

	var baselineFlag *cli.BoolFlag
	for _, flag := range flags {
		if f, ok := flag.(*cli.BoolFlag); ok && f.Name == "baseline-enabled" {
			baselineFlag = f
			break
		}
	}
	if baselineFlag == nil {
		t.Fatal("missing baseline-enabled service flag")
	}
	if baselineFlag.Value {
		t.Fatal("baseline-enabled flag default: got true want false")
	}
	if baselineFlag.Destination != &params.Service.BaselineEnabled {
		t.Fatal("baseline-enabled flag destination does not wire Service.BaselineEnabled")
	}
}

func TestServiceVersionCheckFlagDefaultsOn(t *testing.T) {
	params := &ServiceParameters{Service: &YAMLConfigurationService{}}
	for _, flag := range initServiceFlags(params) {
		f, ok := flag.(*cli.BoolFlag)
		if !ok || f.Name != "version-check" {
			continue
		}
		if !f.Value {
			t.Fatal("version-check flag default: got false want true")
		}
		if f.Destination != &params.Service.VersionCheck {
			t.Fatal("version-check flag does not wire Service.VersionCheck")
		}
		if got := f.Sources.EnvKeys(); len(got) != 1 || got[0] != "SERVICE_VERSION_CHECK" {
			t.Fatalf("version-check env vars = %v, want [SERVICE_VERSION_CHECK]", got)
		}
		return
	}
	t.Fatal("missing version-check service flag")
}

func TestServiceVersionCheckURLFlag(t *testing.T) {
	params := &ServiceParameters{Service: &YAMLConfigurationService{}}
	for _, flag := range initServiceFlags(params) {
		f, ok := flag.(*cli.StringFlag)
		if !ok || f.Name != "version-check-url" {
			continue
		}
		if f.Value != version.VersionDataURL {
			t.Fatalf("version-check-url default = %q, want %q", f.Value, version.VersionDataURL)
		}
		if f.Destination != &params.Service.VersionCheckURL {
			t.Fatal("version-check-url flag does not wire Service.VersionCheckURL")
		}
		if got := f.Sources.EnvKeys(); len(got) != 1 || got[0] != "SERVICE_VERSION_CHECK_URL" {
			t.Fatalf("version-check-url env vars = %v, want [SERVICE_VERSION_CHECK_URL]", got)
		}
		return
	}
	t.Fatal("missing version-check-url service flag")
}
