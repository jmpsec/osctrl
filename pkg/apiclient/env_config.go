package apiclient

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"

	"github.com/jmpsec/osctrl/pkg/types"
)

// envConfigURL is GET/PATCH /api/v1/environments/config/{env}.
func (api *OsctrlAPI) envConfigURL(env string) string {
	return fmt.Sprintf("%s%s", api.Configuration.URL, path.Join(APIPath, APIEnvironments, "config", url.PathEscape(env)))
}

// GetEnvConfig retrieves the raw configuration sections of an environment
func (api *OsctrlAPI) GetEnvConfig(env string) (types.EnvConfigResponse, error) {
	var cnf types.EnvConfigResponse
	raw, err := api.GetGeneric(api.envConfigURL(env), nil)
	if err != nil {
		return cnf, fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	if err := json.Unmarshal(raw, &cnf); err != nil {
		return cnf, fmt.Errorf("can not parse body - %w", err)
	}
	return cnf, nil
}

// PatchEnvConfig replaces one whole configuration section (options, schedule,
// packs, decorators, atc or flags) of an environment with value.
func (api *OsctrlAPI) PatchEnvConfig(env, section, value string) error {
	_, err := api.PatchEnvConfigSections(env, map[string]string{section: value})
	return err
}

// PatchEnvConfigSections updates the named configuration sections (options,
// schedule, packs, decorators, atc or flags) of env in one PATCH request. It
// returns the queries of the saved configuration osquery may not be able to run.
func (api *OsctrlAPI) PatchEnvConfigSections(env string, sections map[string]string) ([]types.QueryWarning, error) {
	if len(sections) == 0 {
		return nil, nil
	}
	var req types.EnvConfigPatchRequest
	fields := map[string]**string{
		"options": &req.Options, "schedule": &req.Schedule, "packs": &req.Packs,
		"decorators": &req.Decorators, "atc": &req.ATC, "flags": &req.Flags,
	}
	for section, value := range sections {
		field := fields[section]
		if field == nil {
			return nil, fmt.Errorf("unknown configuration section %q", section)
		}
		*field = &value
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("error marshaling data - %w", err)
	}
	raw, err := api.ReqGeneric(http.MethodPatch, api.envConfigURL(env), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	var saved types.EnvConfigResponse
	if err := json.Unmarshal(raw, &saved); err != nil {
		return nil, fmt.Errorf("configuration saved, but can not parse body - %w", err)
	}
	return saved.Warnings, nil
}
