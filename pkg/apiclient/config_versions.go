package apiclient

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"strconv"

	"github.com/jmpsec/osctrl/pkg/environments"
)

func (api *OsctrlAPI) configVersionsURL(env string, extra ...string) string {
	segs := append([]string{APIPath, APIEnvironments, "config-versions", url.PathEscape(env)}, extra...)
	return fmt.Sprintf("%s%s", api.Configuration.URL, path.Join(segs...))
}

// ConfigVersions lists the configuration versions of an environment, newest
// first, without their content.
func (api *OsctrlAPI) ConfigVersions(env string) ([]environments.ConfigVersion, error) {
	var versions []environments.ConfigVersion
	raw, err := api.GetGeneric(api.configVersionsURL(env), nil)
	if err != nil {
		return nil, fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	if err := json.Unmarshal(raw, &versions); err != nil {
		return nil, fmt.Errorf("can not parse body - %w", err)
	}
	return versions, nil
}

// ConfigVersion retrieves one configuration version with its content.
func (api *OsctrlAPI) ConfigVersion(env string, id uint) (environments.ConfigVersion, error) {
	var version environments.ConfigVersion
	raw, err := api.GetGeneric(api.configVersionsURL(env, "version", strconv.FormatUint(uint64(id), 10)), nil)
	if err != nil {
		return version, fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	if err := json.Unmarshal(raw, &version); err != nil {
		return version, fmt.Errorf("can not parse body - %w", err)
	}
	return version, nil
}

// RestoreConfigVersion makes a version the configuration of env again.
func (api *OsctrlAPI) RestoreConfigVersion(env string, id uint) error {
	raw, err := api.PostGeneric(api.configVersionsURL(env, "version", strconv.FormatUint(uint64(id), 10), "restore"), nil)
	if err != nil {
		return fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	return nil
}
