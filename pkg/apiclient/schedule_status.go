package apiclient

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"strconv"

	"github.com/jmpsec/osctrl/pkg/types"
)

// ScheduleStatus says how the scheduled and pack queries of env did over the
// last hours.
func (api *OsctrlAPI) ScheduleStatus(env string, hours int) (types.ScheduleStatus, error) {
	var status types.ScheduleStatus
	reqURL := fmt.Sprintf("%s%s?hours=%d", api.Configuration.URL,
		path.Join(APIPath, APIEnvironments, "schedule-status", url.PathEscape(env)), hours)
	raw, err := api.GetGeneric(reqURL, nil)
	if err != nil {
		return status, fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	if err := json.Unmarshal(raw, &status); err != nil {
		return status, fmt.Errorf("can not parse body - %w", err)
	}
	return status, nil
}

// ScheduleResults returns the latest results of a scheduled query of env, or of
// a query of one of its packs, newest first.
func (api *OsctrlAPI) ScheduleResults(env, pack, query string, hours, limit int) (types.ScheduleResults, error) {
	var page types.ScheduleResults
	params := url.Values{"pack": {pack}, "query": {query}, "hours": {strconv.Itoa(hours)}, "limit": {strconv.Itoa(limit)}}
	raw, err := api.GetGeneric(api.Configuration.URL+path.Join(APIPath, APIEnvironments, "schedule-results", url.PathEscape(env))+"?"+params.Encode(), nil)
	if err != nil {
		return page, fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		return page, fmt.Errorf("can not parse body - %w", err)
	}
	return page, nil
}
