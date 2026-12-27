package apiclient

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"path"

	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/types"
)

// GetNodes to retrieve nodes from osctrl
func (api *OsctrlAPI) GetNodes(env, target string) ([]nodes.OsqueryNode, error) {
	var nds []nodes.OsqueryNode
	reqURL := fmt.Sprintf("%s%s", api.Configuration.URL, path.Join(APIPath, APINodes, env, target))
	rawNodes, err := api.GetGeneric(reqURL, nil)
	if err != nil {
		return nds, fmt.Errorf("error api request - %w - %s", err, string(rawNodes))
	}
	if err := json.Unmarshal(rawNodes, &nds); err != nil {
		return nds, fmt.Errorf("can not parse body - %w", err)
	}
	return nds, nil
}

// GetNode to retrieve one node from osctrl
func (api *OsctrlAPI) GetNode(env, identifier string) (nodes.OsqueryNode, error) {
	var node nodes.OsqueryNode
	reqURL := fmt.Sprintf("%s%s", api.Configuration.URL, path.Join(APIPath, APINodes, env, "node", identifier))
	rawNode, err := api.GetGeneric(reqURL, nil)
	if err != nil {
		return node, fmt.Errorf("error api request - %w - %s", err, string(rawNode))
	}
	if err := json.Unmarshal(rawNode, &node); err != nil {
		return node, fmt.Errorf("can not parse body - %w", err)
	}
	return node, nil
}

// DeleteNode to delete node from osctrl
func (api *OsctrlAPI) DeleteNode(env, identifier string) error {
	n := types.ApiNodeGenericRequest{
		UUID: identifier,
	}
	var r types.ApiGenericResponse
	reqURL := fmt.Sprintf("%s%s", api.Configuration.URL, path.Join(APIPath, APINodes, env, "delete"))
	jsonMessage, err := json.Marshal(n)
	if err != nil {
		return fmt.Errorf("error marshaling data - %w", err)
	}
	jsonParam := bytes.NewReader(jsonMessage)
	rawN, err := api.PostGeneric(reqURL, jsonParam)
	if err != nil {
		return fmt.Errorf("error api request - %w - %s", err, string(rawN))
	}
	if err := json.Unmarshal(rawN, &r); err != nil {
		return fmt.Errorf("can not parse body - %w", err)
	}
	return nil
}

// ArchiveNodes archives up to nodes.MaxArchiveNodes nodes of an environment and
// returns what became of each. A preview changes nothing.
func (api *OsctrlAPI) ArchiveNodes(env string, uuids []string, preview bool) ([]nodes.ArchiveResult, error) {
	body, err := json.Marshal(types.ApiNodesArchiveRequest{UUIDs: uuids, Preview: preview})
	if err != nil {
		return nil, fmt.Errorf("error marshaling data - %w", err)
	}
	reqURL := fmt.Sprintf("%s%s", api.Configuration.URL, path.Join(APIPath, APINodes, url.PathEscape(env), "archive"))
	raw, err := api.PostGeneric(reqURL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("error api request - %w - %s", err, string(raw))
	}
	var results []nodes.ArchiveResult
	if err := json.Unmarshal(raw, &results); err != nil {
		return nil, fmt.Errorf("can not parse body - %w", err)
	}
	return results, nil
}

// TagNode to tag node in osctrl
func (api *OsctrlAPI) TagNode(env, identifier, tag string, tagType uint, custom string) error {
	t := types.ApiNodeTagRequest{
		UUID:   identifier,
		Tag:    tag,
		Type:   tagType,
		Custom: custom,
	}
	var r types.ApiGenericResponse
	reqURL := fmt.Sprintf("%s%s", api.Configuration.URL, path.Join(APIPath, APINodes, env, "tag"))
	jsonMessage, err := json.Marshal(t)
	if err != nil {
		return fmt.Errorf("error marshaling data - %w", err)
	}
	jsonParam := bytes.NewReader(jsonMessage)
	rawN, err := api.PostGeneric(reqURL, jsonParam)
	if err != nil {
		return fmt.Errorf("error api request - %w - %s", err, string(rawN))
	}
	if err := json.Unmarshal(rawN, &r); err != nil {
		return fmt.Errorf("can not parse body - %w", err)
	}
	return nil
}

// LookupNode to look up node from osctrl by identifier (UUID, localname or hostname)
func (api *OsctrlAPI) LookupNode(identifier string) (nodes.OsqueryNode, error) {
	var node nodes.OsqueryNode
	l := types.ApiLookupRequest{
		Identifier: identifier,
	}
	jsonMessage, err := json.Marshal(l)
	if err != nil {
		return node, fmt.Errorf("error marshaling data %w", err)
	}
	jsonParam := bytes.NewReader(jsonMessage)
	reqURL := fmt.Sprintf("%s%s", api.Configuration.URL, path.Join(APIPath, APINodes, "lookup"))
	rawNode, err := api.PostGeneric(reqURL, jsonParam)
	if err != nil {
		return node, fmt.Errorf("error api request - %w - %s", err, string(rawNode))
	}
	if err := json.Unmarshal(rawNode, &node); err != nil {
		return node, fmt.Errorf("can not parse body - %w", err)
	}
	return node, nil
}
