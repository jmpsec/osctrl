package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/jmpsec/osctrl/pkg/users"
	"github.com/jmpsec/osctrl/pkg/utils"
)

// nodesArchiveMaxBody fits nodes.MaxArchiveNodes UUIDs of 255 characters.
const nodesArchiveMaxBody = 150 << 10

// NodesArchiveHandler archives many nodes at once.
// @Summary Archive nodes
// @Description Archives and deletes up to 500 nodes of an environment, and returns what became of each: archived, not_found or failed. One that fails does not stop the others. With preview, nothing changes and the nodes that would be archived are ready.
// @Tags nodes
// @Accept json
// @Produce json
// @Param env path string true "Environment name or UUID"
// @Param request body types.ApiNodesArchiveRequest true "The nodes"
// @Success 200 {array} nodes.ArchiveResult
// @Failure 400 {object} types.ApiErrorResponse
// @Failure 401 {object} types.ApiErrorResponse
// @Failure 403 {object} types.ApiErrorResponse
// @Failure 404 {object} types.ApiErrorResponse
// @Failure 500 {object} types.ApiErrorResponse
// @Security ApiKeyAuth
// @Router /api/v1/nodes/{env}/archive [post]
func (h *HandlersApi) NodesArchiveHandler(w http.ResponseWriter, r *http.Request) {
	env, ctx, ok := h.inactivityEnvironment(w, r, users.AdminLevel)
	if !ok {
		return
	}
	var body types.ApiNodesArchiveRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, nodesArchiveMaxBody))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&body)
	if err == nil && decoder.Decode(new(any)) != io.EOF {
		err = errors.New("more than one JSON value")
	}
	if err != nil {
		apiErrorResponse(w, "error parsing the nodes", http.StatusBadRequest, err)
		return
	}
	// A client that goes away must not leave overrides or audit entries behind.
	background, ip := context.WithoutCancel(r.Context()), utils.GetIP(r)
	results, err := h.Nodes.ArchiveNodes(env.ID, body.UUIDs, h.Settings.InactiveHours(env.ID), body.Preview, func(node nodes.OsqueryNode) {
		h.deleteNodeRows(background, node.UUID)
		h.AuditLog.NodeAction(ctx[ctxUser], "deleted node "+node.UUID, ip, env.ID)
	})
	if errors.Is(err, nodes.ErrArchiveRequest) {
		apiErrorResponse(w, err.Error(), http.StatusBadRequest, err)
		return
	}
	if err != nil {
		apiErrorResponse(w, "error archiving nodes", http.StatusInternalServerError, err)
		return
	}
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, results)
}
