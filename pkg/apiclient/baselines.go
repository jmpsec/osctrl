package apiclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strconv"

	"github.com/jmpsec/osctrl/pkg/baselines"
)

// baselines.go — REST wrappers for baseline drift detection.
//
// Routes (registered only with --baseline-enabled):
//   GET    /api/v1/baselines/{env}
//   POST   /api/v1/baselines/{env}
//   GET    /api/v1/baselines/{env}/{id}
//   PATCH  /api/v1/baselines/{env}/{id}
//   DELETE /api/v1/baselines/{env}/{id}
//   GET    /api/v1/baselines/{env}/{id}/nodes[?status=&page=&page_size=]
//   GET    /api/v1/nodes/{env}/node/{uuid}/drift
//   GET    /api/v1/nodes/{env}/node/{uuid}/baseline-evidence/{category}

// ErrBaselinesNotEnabled is returned when osctrl-api runs without
// --baseline-enabled.
var ErrBaselinesNotEnabled = errors.New("baselines are not enabled")

func (api *OsctrlAPI) baselinesURL(env string, elem ...string) string {
	return api.Configuration.URL + path.Join(append([]string{APIPath, "/baselines", url.PathEscape(env)}, elem...)...)
}

func (api *OsctrlAPI) nodeBaselineURL(env, uuid string, elem ...string) string {
	return api.Configuration.URL + path.Join(append([]string{APIPath, "/nodes", url.PathEscape(env), "node", url.PathEscape(uuid)}, elem...)...)
}

// baselineErr turns a failed baseline request into an error. Without the
// setting the routes are not registered (404), so a 404 or 503 is checked
// against /features; any other answer, or an unreadable /features, keeps the
// API's own error.
func (api *OsctrlAPI) baselineErr(err error, raw []byte) error {
	var he *HTTPError
	if errors.As(err, &he) && (he.Code == http.StatusNotFound || he.Code == http.StatusServiceUnavailable) {
		if f, ferr := api.GetFeatures(); ferr == nil && !f.Baselines {
			return ErrBaselinesNotEnabled
		}
	}
	return fmt.Errorf("error api request - %w - %s", err, string(raw))
}

// baselineDo sends a baseline request and decodes a JSON answer into out
// (nil for none).
func (api *OsctrlAPI) baselineDo(method, reqURL string, in, out any) error {
	var body *bytes.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("error marshaling - %w", err)
		}
		body = bytes.NewReader(b)
	}
	var raw []byte
	var err error
	if body != nil {
		raw, err = api.ReqGeneric(method, reqURL, body)
	} else {
		raw, err = api.ReqGeneric(method, reqURL, nil)
	}
	if err != nil {
		return api.baselineErr(err, raw)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("can not parse body - %w", err)
	}
	return nil
}

func idElem(id uint) string { return strconv.FormatUint(uint64(id), 10) }

// GetBaselines lists the baselines of an environment, with node counts in
// the caller's scope.
func (api *OsctrlAPI) GetBaselines(env string) ([]baselines.View, error) {
	var out []baselines.View
	err := api.baselineDo(http.MethodGet, api.baselinesURL(env), nil, &out)
	return out, err
}

// GetBaseline returns one baseline.
func (api *OsctrlAPI) GetBaseline(env string, id uint) (baselines.View, error) {
	var out baselines.View
	err := api.baselineDo(http.MethodGet, api.baselinesURL(env, idElem(id)), nil, &out)
	return out, err
}

// CreateBaseline creates a baseline. Needs admin on the environment.
func (api *OsctrlAPI) CreateBaseline(env string, req baselines.Request) (baselines.View, error) {
	var out baselines.View
	err := api.baselineDo(http.MethodPost, api.baselinesURL(env), req, &out)
	return out, err
}

// UpdateBaseline replaces every field of a baseline; a nil Enabled keeps the
// current value. Needs admin on the environment.
func (api *OsctrlAPI) UpdateBaseline(env string, id uint, req baselines.Request) (baselines.View, error) {
	var out baselines.View
	err := api.baselineDo(http.MethodPatch, api.baselinesURL(env, idElem(id)), req, &out)
	return out, err
}

// DeleteBaseline deletes a baseline and its node statuses.
func (api *OsctrlAPI) DeleteBaseline(env string, id uint) error {
	return api.baselineDo(http.MethodDelete, api.baselinesURL(env, idElem(id)), nil, nil)
}

// GetBaselineNodes returns one page of a baseline's nodes, optionally only
// those with status (baseline, drifted or unknown). Zero page or pageSize
// leaves the server default.
func (api *OsctrlAPI) GetBaselineNodes(env string, id uint, status string, page, pageSize int) (baselines.NodesResponse, error) {
	var out baselines.NodesResponse
	q := url.Values{}
	if status != "" {
		q.Set("status", status)
	}
	if page > 0 {
		q.Set("page", strconv.Itoa(page))
	}
	if pageSize > 0 {
		q.Set("page_size", strconv.Itoa(pageSize))
	}
	reqURL := api.baselinesURL(env, idElem(id), "nodes")
	if len(q) > 0 {
		reqURL += "?" + q.Encode()
	}
	err := api.baselineDo(http.MethodGet, reqURL, nil, &out)
	return out, err
}

// GetNodeDrift returns a node's overall status and its status per baseline.
func (api *OsctrlAPI) GetNodeDrift(env, uuid string) (baselines.DriftResponse, error) {
	var out baselines.DriftResponse
	err := api.baselineDo(http.MethodGet, api.nodeBaselineURL(env, uuid, "drift"), nil, &out)
	return out, err
}

// GetNodeBaselineEvidence returns the latest stored result of one baseline
// query for a node. Its rows are node-reported data.
func (api *OsctrlAPI) GetNodeBaselineEvidence(env, uuid, category string) (baselines.EvidenceResponse, error) {
	var out baselines.EvidenceResponse
	err := api.baselineDo(http.MethodGet, api.nodeBaselineURL(env, uuid, "baseline-evidence", url.PathEscape(category)), nil, &out)
	return out, err
}
