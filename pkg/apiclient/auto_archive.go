package apiclient

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/jmpsec/osctrl/pkg/nodes"
)

func (api *OsctrlAPI) autoArchive(method, env, query string, body io.Reader) (nodes.AutoArchive, error) {
	var status nodes.AutoArchive
	reqURL := fmt.Sprintf("%s%s%s", api.Configuration.URL, path.Join(APIPath, APIEnvironments, "auto-archive", url.PathEscape(env)), query)
	raw, err := api.ReqGeneric(method, reqURL, body)
	if err != nil {
		return status, fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	if err := json.Unmarshal(raw, &status); err != nil {
		return status, fmt.Errorf("can not parse body - %w", err)
	}
	return status, nil
}

// GetAutoArchive returns the auto-archive policy of an environment.
func (api *OsctrlAPI) GetAutoArchive(env string) (nodes.AutoArchive, error) {
	return api.autoArchive(http.MethodGet, env, "", nil)
}

// PreviewAutoArchive returns what a policy of that many days would do now.
func (api *OsctrlAPI) PreviewAutoArchive(env string, days int64) (nodes.AutoArchive, error) {
	return api.autoArchive(http.MethodGet, env, fmt.Sprintf("?days=%d", days), nil)
}

// SetAutoArchive saves the auto-archive policy of an environment; 0 is off.
func (api *OsctrlAPI) SetAutoArchive(env string, days int64) (nodes.AutoArchive, error) {
	return api.autoArchive(http.MethodPut, env, "", strings.NewReader(fmt.Sprintf(`{"days":%d}`, days)))
}
