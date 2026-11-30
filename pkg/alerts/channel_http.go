package alerts

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// channel_http.go holds the shared SSRF/retry plumbing for outbound JSON
// channels. The webhook channel keeps its own signed sender because it has
// additional HMAC behavior.

func validateHTTPTarget(raw string, allowPrivate bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("channel url: %w", stripURLError(err))
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("channel url scheme must be http or https")
	}
	if !allowPrivate {
		if isPrivateHost(u.Hostname()) {
			return nil, fmt.Errorf("channel target %q is a private/loopback address; set allowPrivateTargets to override (dev only)", u.Hostname())
		}
	}
	return u, nil
}

func newChannelHTTPClient(timeoutSeconds int, insecureSkipVerify bool) *http.Client {
	timeout := time.Duration(timeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	transport := &http.Transport{Proxy: http.ProxyFromEnvironment}
	if insecureSkipVerify {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // operator opt-in
	}
	return &http.Client{Timeout: timeout, Transport: transport}
}

// postJSONWithRetry POSTs body up to three times. 4xx other than 429 means the
// receiver understood and rejected the request, so retrying is pointless.
func postJSONWithRetry(client *http.Client, target string, body []byte, headers map[string]string) error {
	const maxAttempts = 3
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			time.Sleep(webhookBackoff * time.Duration(1<<uint(attempt-1)))
		}
		req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "osctrl-alerts")
		for key, value := range headers {
			req.Header.Set(key, value)
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = stripURLError(err)
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		if resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
			return fmt.Errorf("channel receiver rejected with status %d", resp.StatusCode)
		}
		lastErr = fmt.Errorf("channel receiver status %d", resp.StatusCode)
	}
	return fmt.Errorf("channel delivery failed after %d attempts: %w", maxAttempts, lastErr)
}
