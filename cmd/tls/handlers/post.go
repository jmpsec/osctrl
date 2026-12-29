package handlers

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/jmpsec/osctrl/pkg/activity"
	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/nodeconfig"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/posture"
	"github.com/jmpsec/osctrl/pkg/queries"
	"github.com/jmpsec/osctrl/pkg/settings"
	"github.com/jmpsec/osctrl/pkg/types"
	"github.com/jmpsec/osctrl/pkg/utils"
	"github.com/jmpsec/osctrl/pkg/version"
	"github.com/rs/zerolog/log"
	"golang.org/x/sync/semaphore"
	"gorm.io/gorm"
)

// Per-endpoint request-body caps. Anonymous (pre-enroll) endpoints get a
// small cap; authenticated osquery endpoints get the headroom they need
// for legitimate workloads. Caps are an upper bound — handlers that
// previously read unbounded bodies now reject larger payloads with 413
// instead of letting the process OOM. (Tighten or relax via cfg later.)
const (
	maxBodyEnroll      = 64 * 1024         // 64 KiB — enroll request JSON
	maxBodyConfig      = 64 * 1024         // 64 KiB — config request JSON
	maxBodyLog         = 100 * 1024 * 1024 // 100 MiB — status/result log batch
	maxBodyQueryRead   = 16 * 1024         // 16 KiB — distributed-read request
	maxBodyQueryWrite  = 100 * 1024 * 1024 // 100 MiB — distributed-write result
	maxBodyCarveInit   = 8 * 1024          // 8 KiB — carve session init
	maxBodyCarveBlock  = 16 * 1024 * 1024  // 16 MiB — carve block (osquery carver_block_size default is 5 MiB)
	maxBodyQuickEnroll = 8 * 1024          // 8 KiB — quick-enroll
	maxBodyFlags       = 8 * 1024          // 8 KiB — flags request
	maxBodyCert        = 8 * 1024          // 8 KiB — cert request
	maxBodyVerify      = 8 * 1024          // 8 KiB — verify request
	maxBodyScript      = 8 * 1024          // 8 KiB — script request
	maxBodyOsqueryConf = 2 * 1024 * 1024   // 2 MiB — osctrld config push (base64+gzip; decompressed is capped at 500 KiB further down)
)

// readBody enforces the per-endpoint cap before reading the body. Wraps
// http.MaxBytesReader so the connection is closed cleanly on overflow
// rather than the handler streaming an arbitrarily large body.
//
// On overflow it writes 413 Payload Too Large directly and returns the
// MaxBytesError — callers should just `return` without writing another
// status (a second WriteHeader is a no-op but logs a noisy warning).
// osquery agents back off on 413 but not on 500, so distinguishing the
// two matters for fleet stability.
func readBody(w http.ResponseWriter, r *http.Request, max int64) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, max)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			utils.HTTPResponse(w, "", http.StatusRequestEntityTooLarge, []byte(""))
		}
	}
	return body, err
}

// logIngestBudget caps the bytes of log batches being processed at once. A
// slow sink then turns into 503s that osquery retries, instead of a backlog
// of batches held in memory.
// ponytail: fixed budget, make it a flag if a fleet needs more parallelism.
const logIngestBudget = 256 << 20

var logIngest = semaphore.NewWeighted(logIngestBudget)

// queryIngestBudget caps the bytes of distributed query results being
// processed at once, separate from logs so large results can't starve them.
// A request waits for room rather than piling results into memory.
// shortcut: fixed budget, make it a flag if a fleet needs more parallelism.
const queryIngestBudget = 256 << 20

var queryIngest = semaphore.NewWeighted(queryIngestBudget)

// logTypeLabel bounds the log_type metric label; the node chooses the value.
func logTypeLabel(logType string) string {
	if logType == types.ResultLog || logType == types.StatusLog {
		return logType
	}
	return "other"
}

// isMaxBytesError reports whether err is a body-size cap rejection.
// Callers that already had their own status-write boilerplate use this
// to skip the 500 fallthrough when readBody has already written 413.
func isMaxBytesError(err error) bool {
	var maxErr *http.MaxBytesError
	return errors.As(err, &maxErr)
}

// getEnv resolves the environment in the path. An environment that does not
// exist returns known=false and a nil error: the caller answers it exactly
// like a bad credential for a known environment, so a scanner cannot tell
// which UUIDs exist. Any other lookup error is logged and returned.
func (h *HandlersTLS) getEnv(ctx context.Context, envVar, handler string) (env environments.TLSEnvironment, known bool, err error) {
	env, err = h.EnvCache.GetByUUID(ctx, envVar)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		log.Debug().Str("handler", handler).Msg("unknown environment")
		unknownEnvironment.WithLabelValues(handler).Inc()
		return environments.TLSEnvironment{}, false, nil
	}
	if err != nil {
		log.Err(err).Msg("error getting environment")
		return env, false, err
	}
	return env, true, nil
}

// EnrollHandler - Function to handle the enroll requests from osquery nodes
func (h *HandlersTLS) EnrollHandler(w http.ResponseWriter, r *http.Request) {
	// Retrieve environment variable
	envVar := r.PathValue("env")
	if envVar == "" {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// To prevent abuse, check if the received UUID is valid
	if !utils.CheckUUID(envVar) {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// Get environment
	env, known, err := h.getEnv(context.TODO(), envVar, "EnrollHandler")
	if err != nil {
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Debug HTTP for environment
	if h.debugHTTPAll() {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Decode read POST body
	var t types.EnrollRequest
	body, err := readBody(w, r, maxBodyEnroll)
	if err != nil {
		log.Err(err).Msg("error reading POST body")
		if !isMaxBytesError(err) {
			utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		}
		return
	}
	if err := json.Unmarshal(body, &t); err != nil {
		log.Err(err).Msg("error parsing POST body")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Per-host filtered HTTP debug dump. In legacy (no-filter) mode the
	// top-of-handler dump already covered this request. For enroll the
	// host identifier is the osquery host_identifier; it becomes the
	// node UUID (uppercased) once the node is created.
	if h.shouldDebugHTTP(t.HostIdentifier) {
		utils.DebugHTTPDumpWithBody(h.DebugHTTP, r, body, h.DebugHTTPConfig.ShowBody)
	}
	// Check if received secret is valid
	var nodeKey string
	var newNode nodes.OsqueryNode
	nodeInvalid := true
	if known && h.checkValidSecret(t.EnrollSecret, env) {
		// Checked only after the secret, so a disabled environment answers
		// a wrong secret like an unknown one.
		if !env.AcceptEnrolls {
			utils.HTTPResponse(w, "", http.StatusServiceUnavailable, []byte(""))
			return
		}
		// Generate node_key using UUID as entropy
		nodeKey = generateNodeKey()
		newNode = nodeFromEnroll(t, env, utils.GetIP(r), nodeKey, len(body))
		// Check if UUID exists already, if so archive node and enroll new node
		// Scoped to this environment: the same UUID may be enrolled elsewhere,
		// and that row must not be touched with this environment's secret.
		if existing, err := h.Nodes.GetByUUIDEnv(t.HostIdentifier, env.ID); err == nil {
			if err := h.Nodes.Archive(existing, "exists"); err != nil {
				log.Err(err).Msg("error archiving node")
			}
			// Update existing with new enroll data
			if err := h.Nodes.Update(existing, newNode); err != nil {
				log.Err(err).Msg("error updating existing node")
			} else {
				nodeInvalid = false
			}
		} else { // New node, persist it
			// A host that was archived gets its node ID back, and with it its
			// tags and history.
			if newNode.ID, err = h.Nodes.ArchivedID(newNode.UUID, env.ID); err != nil {
				log.Err(err).Msg("error looking up archived node")
			}
			if err := h.Nodes.Create(&newNode); err != nil {
				log.Err(err).Msg("error creating node")
			} else {
				nodeInvalid = false
				if err := h.Tags.AutoTagNode(env.Name, newNode, "osctrl-tls"); err != nil {
					log.Err(err).Msg("error tagging node")
				}
			}
		}
	} else {
		if known {
			log.Err(err).Msg("invalid enrolling secret")
			h.AuditLog.FailedEnroll(utils.GetIP(r), env.Name, "invalid enroll secret", env.ID)
		}
		utils.HTTPResponse(w, "", http.StatusForbidden, []byte(""))
		return
	}
	if !nodeInvalid {
		h.recordActivity(env.UUID, newNode.UUID, activity.EventEnroll)
		h.AuditLog.NewEnroll(newNode.UUID, utils.GetIP(r), env.ID)
	}
	response := types.EnrollResponse{NodeKey: nodeKey, NodeInvalid: nodeInvalid}
	// Debug HTTP
	if env.DebugHTTP {
		log.Debug().Msgf("Response: %+v", response)
	}
	// Serialize and send response
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, response)
}

// ConfigHandler - Function to handle the configuration requests from osquery nodes
func (h *HandlersTLS) ConfigHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var response interface{}
	// Retrieve environment variable
	envVar := r.PathValue("env")
	if envVar == "" {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// To prevent abuse, check if the received UUID is valid
	if !utils.CheckUUID(envVar) {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// Get environment
	env, known, err := h.getEnv(ctx, envVar, "ConfigHandler")
	if err != nil {
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Debug HTTP for environment
	if h.debugHTTPAll() {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Decode read POST body
	var t types.ConfigRequest
	body, err := readBody(w, r, maxBodyConfig)
	if err != nil {
		log.Err(err).Msg("error reading POST body")
		if !isMaxBytesError(err) {
			utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		}
		return
	}
	if err := json.Unmarshal(body, &t); err != nil {
		log.Err(err).Msg("error parsing POST body")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// We need to update the node info in another go routine
	node, nodeErr := h.Nodes.GetByKey(t.NodeKey)
	matchedUUID := ""
	if nodeErr == nil {
		matchedUUID = node.UUID
	}
	// Per-host filtered HTTP debug dump. Legacy (no-filter) mode already
	// dumped this request at the top of the handler.
	if h.shouldDebugHTTP(matchedUUID) {
		utils.DebugHTTPDumpWithBody(h.DebugHTTP, r, body, h.DebugHTTPConfig.ShowBody)
	}
	if nodeErr == nil {
		// Check if node belongs to the environment; no node belongs to an
		// unknown one
		if !known || node.EnvironmentID != env.ID {
			log.Warn().Msgf("node UUID: %s in %s environment does not belong to the environment", node.UUID, env.Name)
			response = types.ConfigResponse{NodeInvalid: true}
			utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, response)
			return
		}
		// Node and environment match, so we can proceed to update the node
		ip := utils.GetIP(r)
		h.WriteHandler.addEvent(lastSeenUpdate{NodeID: node.ID, IP: ip, SeenAt: time.Now()})
		log.Debug().Msgf("node-uuid: %s with nodeid %d added to batch writer for config update", node.UUID, node.ID)
		h.recordActivity(env.UUID, node.UUID, activity.EventConfig)

		// Record ingested data
		requestSize.WithLabelValues(string(env.UUID), "ConfigHandler").Observe(float64(len(body)))
		log.Debug().Msgf("node UUID: %s in %s environment ingested %d bytes for ConfigHandler endpoint", node.UUID, env.Name, len(body))
		conf, err := h.targetedConfiguration(ctx, env, node)
		if err != nil {
			// osquery keeps the configuration it has when a fetch fails.
			log.Err(err).Msgf("node UUID: %s in %s environment: error targeting the configuration", node.UUID, env.Name)
			utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
			return
		}
		response = []byte(conf)
	} else {
		response = types.ConfigResponse{NodeInvalid: true}
	}
	// Debug HTTP
	if env.DebugHTTP {
		if x, ok := response.([]byte); ok {
			log.Debug().Msgf("Configuration: %s", string(x))
		} else {
			log.Debug().Msgf("Configuration: %+v", response)
		}
	}
	// Send response
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, response)
}

// targetedConfiguration returns the node's configuration with the scheduled
// queries and packs that are for its tags. The override goes in first, so it
// can neither bring back part of a query that is not for the node, nor lose to
// the tags when it changes them.
func (h *HandlersTLS) targetedConfiguration(ctx context.Context, env environments.TLSEnvironment, node nodes.OsqueryNode) (string, error) {
	return environments.TargetedConfiguration(h.nodeConfiguration(ctx, env, node.UUID), func() ([]string, error) {
		if h.Tags == nil {
			return nil, errors.New("no tags manager")
		}
		return h.Tags.NamesByNodeID(node.ID)
	})
}

// nodeConfiguration returns the environment configuration with the node's
// active override merged in. Any failure serves the environment configuration
// unchanged, so a bad override can never break a node's config fetch.
func (h *HandlersTLS) nodeConfiguration(ctx context.Context, env environments.TLSEnvironment, nodeUUID string) string {
	if h.NodeConfig == nil {
		return env.Configuration
	}
	o, err := h.NodeConfig.Active(ctx, nodeUUID, env.ID, time.Now())
	if err == nil && o != nil {
		if err = nodeconfig.Validate(o.Config); err == nil {
			var merged string
			if merged, err = nodeconfig.Merge(env.Configuration, o.Config); err == nil {
				return merged
			}
		}
	}
	if err != nil {
		log.Err(err).Msgf("node UUID: %s in %s environment: serving environment configuration without node override", nodeUUID, env.Name)
	}
	return env.Configuration
}

// LogHandler - Function to handle the log requests from osquery nodes, both status and results
func (h *HandlersTLS) LogHandler(w http.ResponseWriter, r *http.Request) {
	// Retrieve environment variable
	envVar := r.PathValue("env")
	if envVar == "" {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// To prevent abuse, check if the received UUID is valid
	if !utils.CheckUUID(envVar) {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// Get environment
	env, known, err := h.getEnv(context.TODO(), envVar, "LogHandler")
	if err != nil {
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Check if body is compressed, if so, uncompress
	if r.Header.Get("Content-Encoding") == "gzip" {
		r.Body, err = gzip.NewReader(r.Body)
		if err != nil {
			log.Err(err).Msg("error decoding gzip body")
			utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
			return
		}
		defer func() {
			if err := r.Body.Close(); err != nil {
				log.Err(err).Msg("Failed to close body")
				utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
				return
			}
		}()
	}
	// Debug HTTP here so the body will be uncompressed
	if h.debugHTTPAll() {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Extract POST body and decode JSON
	var t types.LogRequest
	body, err := readBody(w, r, maxBodyLog)
	if err != nil {
		log.Err(err).Msg("error reading POST body")
		if !isMaxBytesError(err) {
			utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		}
		return
	}
	if err := json.Unmarshal(body, &t); err != nil {
		log.Err(err).Msg("error parsing POST body")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// osquery's TLS logger sends only result and status logs. Every other log
	// type is a sink category osctrl emits itself (query, carve.meta,
	// carve.data, santa), which an osquery node must not be able to forge.
	if t.LogType != types.ResultLog && t.LogType != types.StatusLog {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	defer func() {
		if err := r.Body.Close(); err != nil {
			log.Err(err).Msg("Failed to close body")
			utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
			return
		}
	}()
	var nodeInvalid bool
	var response types.LogResponse
	// Check if provided node_key is valid and if so, update node
	node, nodeErr := h.Nodes.GetByKey(t.NodeKey)
	matchedUUID := ""
	if nodeErr == nil {
		matchedUUID = node.UUID
	}
	// Per-host filtered HTTP debug dump. Legacy (no-filter) mode already
	// dumped this request at the top of the handler.
	if h.shouldDebugHTTP(matchedUUID) {
		utils.DebugHTTPDumpWithBody(h.DebugHTTP, r, body, h.DebugHTTPConfig.ShowBody)
	}
	if nodeErr == nil {
		// Check if node belongs to the environment; no node belongs to an
		// unknown one
		if !known || node.EnvironmentID != env.ID {
			log.Warn().Msgf("node UUID: %s in %s environment does not belong to the environment", node.UUID, env.Name)
			response = types.LogResponse{NodeInvalid: true}
			utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, response)
			return
		}
		// Node and environment match, so we can proceed to update the node
		nodeInvalid = false
		// Record ingested data
		requestSize.WithLabelValues(string(env.UUID), "LogHandler").Observe(float64(len(body)))
		log.Debug().Msgf("node UUID: %s in %s environment ingested %d bytes for LogHandler endpoint", node.UUID, env.Name, len(body))
		if typ, ok := logActivityType(t.LogType); ok {
			h.recordActivity(env.UUID, node.UUID, typ)
		}
		// Process the batch inside the request, within the ingestion byte
		// budget, and acknowledge it only once stored: on 503 or 500 osquery
		// keeps the batch and sends it again.
		if !logIngest.TryAcquire(int64(len(body))) {
			logBackpressure.Inc()
			utils.HTTPResponse(w, "", http.StatusServiceUnavailable, []byte(""))
			return
		}
		defer logIngest.Release(int64(len(body)))
		start := time.Now()
		results, err := h.Logs.ProcessLogs(node, t.Data, t.LogType, env.ID, env.Name, utils.GetIP(r), len(body), env.DebugHTTP)
		logProcessDuration.WithLabelValues(string(env.UUID), logTypeLabel(t.LogType)).Observe(time.Since(start).Seconds())
		if err != nil {
			log.Err(err).Msgf("node UUID: %s in %s environment: logs not stored, asking node to retry", node.UUID, env.Name)
			utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
			return
		}
		// Count ERROR-severity status logs into the activity rollup.
		// Done here rather than at the sink so the counter is identical
		// whatever logger.type is configured — with an external sink
		// (S3, Splunk, Kafka) nothing lands in the database to count
		// later.
		if t.LogType == types.StatusLog {
			h.recordActivityCount(env.UUID, node.UUID, activity.EventStatusError, countStatusErrors(t.Data))
		}
		// Ingest posture data from result logs (if enabled)
		if h.Posture != nil && t.LogType == "result" {
			h.ingestPosture(results, node.UUID, env.Name)
		}
		// Store vulnerability inventory (if enabled)
		if h.Vulns != nil && t.LogType == "result" {
			h.Vulns.Ingest(node.UUID, env.ID, results)
		}
		// Store baseline evidence (if enabled). Keyed by the node row, so a
		// UUID enrolled in two environments keeps separate evidence.
		if h.Baselines != nil && t.LogType == "result" {
			h.Baselines.Ingest(node.ID, env.ID, results)
		}
	} else {
		nodeInvalid = true
	}
	// Prepare response
	response = types.LogResponse{NodeInvalid: nodeInvalid}
	// Debug
	if env.DebugHTTP {
		log.Debug().Msgf("Response: %+v", response)
	}
	// Serialize and send response
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, response)
}

// QueryReadHandler - Function to handle on-demand queries to osquery nodes
func (h *HandlersTLS) QueryReadHandler(w http.ResponseWriter, r *http.Request) {
	// Retrieve environment variable
	envVar := r.PathValue("env")
	if envVar == "" {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// To prevent abuse, check if the received UUID is valid
	if !utils.CheckUUID(envVar) {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// Get environment
	env, known, err := h.getEnv(context.TODO(), envVar, "QueryReadHandler")
	if err != nil {
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Debug HTTP
	if h.debugHTTPAll() {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Decode read POST body
	var t types.QueryReadRequest
	body, err := readBody(w, r, maxBodyQueryRead)
	if err != nil {
		log.Err(err).Msg("error reading POST body")
		if !isMaxBytesError(err) {
			utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		}
		return
	}
	if err := json.Unmarshal(body, &t); err != nil {
		log.Err(err).Msg("error parsing POST body")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	var nodeInvalid, accelerate bool
	var response interface{}
	qs := make(queries.QueryReadQueries)
	// Check if provided node_key is valid and if so, update node
	node, nodeErr := h.Nodes.GetByKey(t.NodeKey)
	matchedUUID := ""
	if nodeErr == nil {
		matchedUUID = node.UUID
	}
	// Per-host filtered HTTP debug dump. Legacy (no-filter) mode already
	// dumped this request at the top of the handler.
	if h.shouldDebugHTTP(matchedUUID) {
		utils.DebugHTTPDumpWithBody(h.DebugHTTP, r, body, h.DebugHTTPConfig.ShowBody)
	}
	if nodeErr == nil {
		// Check if node belongs to the environment; no node belongs to an
		// unknown one
		if !known || node.EnvironmentID != env.ID {
			log.Warn().Msgf("node UUID: %s in %s environment does not belong to the environment", node.UUID, env.Name)
			response = types.ConfigResponse{NodeInvalid: true}
			utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, response)
			return
		}
		// Node and environment match, so we can proceed
		// Record ingested data
		requestSize.WithLabelValues(string(env.UUID), "QueryRead").Observe(float64(len(body)))
		log.Debug().Msgf("node UUID: %s in %s environment ingested %d bytes for QueryReadHandler endpoint", node.UUID, env.Name, len(body))
		// Authentication succeeded even if dispatch SQL is temporarily unavailable.
		h.WriteHandler.addEvent(lastSeenUpdate{NodeID: node.ID, IP: utils.GetIP(r), SeenAt: time.Now(), QueryRead: true})
		h.recordActivity(env.UUID, node.UUID, activity.EventQueryRead)
		// Get queries and update node
		nodeInvalid = false
		qs, accelerate, err = h.Queries.NodeQueries(node)
		if err != nil {
			log.Err(err).Msg("error getting queries from db")
			utils.HTTPResponse(w, "", http.StatusServiceUnavailable, []byte(""))
			return
		}
		accelerate = h.shouldAccelerateQueryRead(node, accelerate)
	} else {
		log.Err(nodeErr).Msg("GetByKey")
		nodeInvalid = true
		accelerate = false
	}
	// Serialize queries
	if h.allowsAcceleratedQueries(accelerate) {
		sAccelerate := h.acceleratedSeconds(r.Context())
		response = types.AcceleratedQueryReadResponse{Queries: qs, Accelerate: sAccelerate, NodeInvalid: nodeInvalid}
	} else {
		response = types.QueryReadResponse{Queries: qs, NodeInvalid: nodeInvalid}
	}
	// Debug HTTP
	if env.DebugHTTP {
		log.Debug().Msgf("Response: %+v", response)
	}
	// Serialize and send response
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, response)
}

// QueryWriteHandler - Function to handle distributed query results from osquery nodes
func (h *HandlersTLS) QueryWriteHandler(w http.ResponseWriter, r *http.Request) {
	// Retrieve environment variable
	envVar := r.PathValue("env")
	if envVar == "" {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// To prevent abuse, check if the received UUID is valid
	if !utils.CheckUUID(envVar) {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// Get environment
	env, known, err := h.getEnv(context.TODO(), envVar, "QueryWriteHandler")
	if err != nil {
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Debug HTTP
	if h.debugHTTPAll() {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Decode read POST body
	var t types.QueryWriteRequest
	body, err := readBody(w, r, maxBodyQueryWrite)
	if err != nil {
		log.Err(err).Msg("error reading POST body")
		if !isMaxBytesError(err) {
			utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		}
		return
	}
	if err := json.Unmarshal(body, &t); err != nil {
		log.Err(err).Msg("error parsing POST body")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	var nodeInvalid bool
	var response types.QueryWriteResponse
	// Check if provided node_key is valid and if so, update node
	node, nodeErr := h.Nodes.GetByKey(t.NodeKey)
	matchedUUID := ""
	if nodeErr == nil {
		matchedUUID = node.UUID
	}
	// Per-host filtered HTTP debug dump. Legacy (no-filter) mode already
	// dumped this request at the top of the handler.
	if h.shouldDebugHTTP(matchedUUID) {
		utils.DebugHTTPDumpWithBody(h.DebugHTTP, r, body, h.DebugHTTPConfig.ShowBody)
	}
	if nodeErr == nil {
		// Check if node belongs to the environment; no node belongs to an
		// unknown one
		if !known || node.EnvironmentID != env.ID {
			log.Warn().Msgf("node UUID: %s in %s environment does not belong to the environment", node.UUID, env.Name)
			response = types.QueryWriteResponse{NodeInvalid: true}
			utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, response)
			return
		}
		// Node and environment match, so we can proceed
		// Record ingested data
		requestSize.WithLabelValues(string(env.UUID), "QueryWrite").Observe(float64(len(body)))
		log.Debug().Msgf("node UUID: %s in %s environment ingested %d bytes for QueryWriteHandler endpoint", node.UUID, env.Name, len(body))

		nodeInvalid = false
		// Wait for room in the results budget before any side effect, so a
		// request that gives up (503, osquery retries) changed nothing.
		weight := int64(len(body))
		if err := queryIngest.Acquire(r.Context(), weight); err != nil {
			log.Warn().Msgf("node UUID: %s in %s environment: query results budget full, asking node to retry", node.UUID, env.Name)
			utils.HTTPResponse(w, "", http.StatusServiceUnavailable, []byte(""))
			return
		}
		for name, c := range t.Queries {
			var carves []types.QueryCarveScheduled
			if err := json.Unmarshal(c, &carves); err == nil {
				for _, cc := range carves {
					if cc.Carve == "1" {
						if err := h.ProcessCarveWrite(cc, name, t.NodeKey, env.Name); err != nil {
							log.Err(err).Msg("error scheduling carve")
						}
					}
				}
			}
		}
		// Refresh node last seen
		ip := utils.GetIP(r)
		h.WriteHandler.addEvent(lastSeenUpdate{NodeID: node.ID, IP: ip, SeenAt: time.Now()})
		// Process submitted results and mark query as processed
		h.recordActivity(env.UUID, node.UUID, activity.EventQueryWrite)
		go func() {
			defer queryIngest.Release(weight)
			start := time.Now()
			h.Logs.ProcessLogQueryResult(t, env.ID, env.DebugHTTP)
			h.syncAnsweredCarves(t, env.ID)
			duration := time.Since(start).Seconds()
			distributedQueryProcessingDuration.WithLabelValues(string(env.UUID)).Observe(duration)
		}()
	} else {
		nodeInvalid = true
	}
	// Prepare response
	response = types.QueryWriteResponse{NodeInvalid: nodeInvalid}
	// Debug HTTP
	if env.DebugHTTP {
		log.Debug().Msgf("Response: %+v", response)
	}
	// Send response
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, response)
}

// QuickEnrollHandler - Function to handle the endpoint for quick enrollment script distribution
func (h *HandlersTLS) QuickEnrollHandler(w http.ResponseWriter, r *http.Request) {
	// Retrieve environment variable
	envVar := r.PathValue("env")
	if envVar == "" {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// To prevent abuse, check if the received UUID is valid
	if !utils.CheckUUID(envVar) {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// Get environment
	env, known, err := h.getEnv(r.Context(), envVar, "QuickEnrollHandler")
	if err != nil {
		utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusInternalServerError, TLSResponse{Message: "Invalid"})
		return
	}
	// Debug HTTP
	if h.debugHTTPAll() {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Retrieve type of script
	script := r.PathValue("script")
	if script == "" {
		log.Warn().Msg("Script is missing")
		utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusInternalServerError, TLSResponse{Message: "Invalid"})
		return
	}
	// Retrieve SecretPath variable
	secretPath := r.PathValue("secretpath")
	if secretPath == "" {
		log.Warn().Msg("Path is missing")
		utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusInternalServerError, TLSResponse{Message: "Invalid"})
		return
	}
	// Check if provided SecretPath is valid and is not expired
	if strings.HasPrefix(script, settings.ScriptEnroll) {
		if !known || !h.checkValidEnrollSecretPath(env, secretPath) {
			log.Warn().Msg("Invalid secret path for enrolling")
			utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusInternalServerError, TLSResponse{Message: "Invalid"})
			return
		}
		if !h.checkExpiredEnrollSecretPath(env) {
			log.Warn().Msg("Expired enrolling path")
			utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusInternalServerError, TLSResponse{Message: "Expired"})
			return
		}
	} else if strings.HasPrefix(script, settings.ScriptRemove) {
		if !known || !h.checkValidRemoveSecretPath(env, secretPath) {
			log.Warn().Msg("Invalid secret path for removing")
			utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusInternalServerError, TLSResponse{Message: "Invalid"})
			return
		}
		if !h.checkExpiredRemoveSecretPath(env) {
			log.Warn().Msg("Expired removing path")
			utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusInternalServerError, TLSResponse{Message: "Expired"})
			return
		}
	}
	// Prepare response with the script. Any script reaching here for an
	// unknown environment is not a valid one, so it fails like QuickAddScript.
	if !known {
		utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusInternalServerError, TLSResponse{Message: "Error generating script"})
		return
	}
	quickScript, err := environments.QuickAddScript("osctrl-"+env.Name, script, env)
	if err != nil {
		log.Err(err).Msg("error getting script")
		utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusInternalServerError, TLSResponse{Message: "Error generating script"})
		return
	}
	// Send response
	utils.HTTPResponse(w, utils.TextPlainUTF8, http.StatusOK, []byte(quickScript))
}

// QuickRemoveHandler - Function to handle the endpoint for quick removal script
func (h *HandlersTLS) QuickRemoveHandler(w http.ResponseWriter, r *http.Request) {
	// Retrieve environment variable
	envVar := r.PathValue("env")
	if envVar == "" {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// To prevent abuse, check if the received UUID is valid
	if !utils.CheckUUID(envVar) {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// Get environment
	env, known, err := h.getEnv(r.Context(), envVar, "QuickRemoveHandler")
	if err != nil {
		utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusInternalServerError, TLSResponse{Message: "Invalid"})
		return
	}
	// Debug HTTP
	if h.debugHTTPAll() {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Retrieve type of script
	script := r.PathValue("script")
	if script == "" {
		log.Warn().Msg("Script is missing")
		utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusInternalServerError, TLSResponse{Message: "Invalid"})
		return
	}
	// Retrieve SecretPath variable
	secretPath := r.PathValue("secretpath")
	if secretPath == "" {
		log.Warn().Msg("Path is missing")
		utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusInternalServerError, TLSResponse{Message: "Invalid"})
		return
	}
	// Check if provided SecretPath is valid and is not expired
	if strings.HasPrefix(script, settings.ScriptEnroll) {
		if !known || !h.checkValidEnrollSecretPath(env, secretPath) {
			log.Debug().Msg("Invalid secret path for enrolling")
			utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusInternalServerError, TLSResponse{Message: "Invalid"})
			return
		}
		if !h.checkExpiredEnrollSecretPath(env) {
			log.Debug().Msg("Expired enrolling path")
			utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusInternalServerError, TLSResponse{Message: "Expired"})
			return
		}
	} else if strings.HasPrefix(script, settings.ScriptRemove) {
		if !known || !h.checkValidRemoveSecretPath(env, secretPath) {
			log.Debug().Msg("Invalid secret path for removing")
			utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusInternalServerError, TLSResponse{Message: "Invalid"})
			return
		}
		if !h.checkExpiredRemoveSecretPath(env) {
			log.Debug().Msg("Expired removing path")
			utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusInternalServerError, TLSResponse{Message: "Expired"})
			return
		}
	}
	// Prepare response with the script. Any script reaching here for an
	// unknown environment is not a valid one, so it fails like QuickAddScript.
	if !known {
		utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusInternalServerError, TLSResponse{Message: "Error generating script"})
		return
	}
	quickScript, err := environments.QuickAddScript("osctrl-"+env.Name, script, env)
	if err != nil {
		log.Err(err).Msg("error getting script")
		utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusInternalServerError, TLSResponse{Message: "Error generating script"})
		return
	}
	// Send response
	utils.HTTPResponse(w, utils.TextPlainUTF8, http.StatusOK, []byte(quickScript))
}

// CarveInitHandler - Function to handle the initialization of the file carver
// This function does not use go routines to handle requests because the session_id returned
// must be already created in the DB, otherwise block requests will fail.
func (h *HandlersTLS) CarveInitHandler(w http.ResponseWriter, r *http.Request) {
	// Retrieve environment variable
	envVar := r.PathValue("env")
	if envVar == "" {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// To prevent abuse, check if the received UUID is valid
	if !utils.CheckUUID(envVar) {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// Get environment
	env, known, err := h.getEnv(r.Context(), envVar, "CarveInitHandler")
	if err != nil {
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Debug HTTP
	if h.debugHTTPAll() {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Decode read POST body
	var t types.CarveInitRequest
	body, err := readBody(w, r, maxBodyCarveInit)
	if err != nil {
		log.Err(err).Msg("error reading POST body")
		if !isMaxBytesError(err) {
			utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		}
		return
	}
	if err := json.Unmarshal(body, &t); err != nil {
		log.Err(err).Msg("error parsing POST body")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	initCarve := false
	var carveSessionID string
	var response types.CarveInitResponse
	// Check if provided node_key is valid and if so, update node
	node, nodeErr := h.Nodes.GetByKey(t.NodeKey)
	matchedUUID := ""
	if nodeErr == nil {
		matchedUUID = node.UUID
	}
	// Per-host filtered HTTP debug dump. Legacy (no-filter) mode already
	// dumped this request at the top of the handler.
	if h.shouldDebugHTTP(matchedUUID) {
		utils.DebugHTTPDumpWithBody(h.DebugHTTP, r, body, h.DebugHTTPConfig.ShowBody)
	}
	if nodeErr == nil {
		// Check if node belongs to the environment; no node belongs to an
		// unknown one
		if !known || node.EnvironmentID != env.ID {
			log.Warn().Msgf("node UUID: %s in %s environment does not belong to the environment", node.UUID, env.Name)
			response = types.CarveInitResponse{Success: false, SessionID: ""}
			utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, response)
			return
		}
		// Node and environment match, so we can proceed
		// Record ingested data
		requestSize.WithLabelValues(string(env.UUID), "CarveInit").Observe(float64(len(body)))
		log.Debug().Msgf("node UUID: %s in %s environment ingested %d bytes for CarveInitHandler endpoint", node.UUID, env.Name, len(body))
		// Initialize carve
		initCarve = true
		carveSessionID = generateCarveSessionID()
		// Process carve init
		if err := h.ProcessCarveInit(t, carveSessionID, env.Name, node); err != nil {
			log.Err(err).Msg("error processing carve init")
			initCarve = false
		}
		// Refresh last seen
		ip := utils.GetIP(r)
		h.WriteHandler.addEvent(lastSeenUpdate{NodeID: node.ID, IP: ip, SeenAt: time.Now()})
	}
	// Prepare response
	response = types.CarveInitResponse{Success: initCarve, SessionID: carveSessionID}
	// Debug HTTP
	if env.DebugHTTP {
		log.Debug().Msgf("Response: %+v", response)
	}
	// Send response
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, response)
}

// CarveBlockHandler - Function to handle the blocks of the file carver
func (h *HandlersTLS) CarveBlockHandler(w http.ResponseWriter, r *http.Request) {
	// Retrieve environment variable
	envVar := r.PathValue("env")
	if envVar == "" {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// To prevent abuse, check if the received UUID is valid
	if !utils.CheckUUID(envVar) {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// Get environment
	env, known, err := h.getEnv(r.Context(), envVar, "CarveBlockHandler")
	if err != nil {
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Debug HTTP
	if h.debugHTTPAll() {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Decode read POST body
	var t types.CarveBlockRequest
	body, err := readBody(w, r, maxBodyCarveBlock)
	if err != nil {
		log.Err(err).Msg("error reading POST body")
		if !isMaxBytesError(err) {
			utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		}
		return
	}
	if err := json.Unmarshal(body, &t); err != nil {
		log.Err(err).Msg("error parsing POST body")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	blockCarve := false
	// Check if provided session_id matches with the request_id (carve query name)
	if carve, err := h.Carves.GetCheckCarve(t.SessionID, t.RequestID); err == nil {
		if !known || carve.EnvironmentID != env.ID {
			log.Warn().Msgf("CarveBlockHandler: carve env %d does not match URL env %d", carve.EnvironmentID, env.ID)
			utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, types.CarveBlockResponse{Success: false})
			return
		}
		// Record ingested data
		requestSize.WithLabelValues(string(env.UUID), "CarveBlock").Observe(float64(len(body)))
		log.Info().Msgf("node %d in %s environment ingested %d bytes for CarveBlockHandler endpoint", carve.NodeID, env.Name, len(body))
		// Acknowledge only a block that is stored; the node retries otherwise.
		if err := h.ProcessCarveBlock(t, carve, env.Name); err != nil {
			log.Err(err).Msg("error storing carve block")
		} else {
			blockCarve = true
			go h.finishCarveBlock(t, carve, env.Name)
		}
		// Refresh last seen
		ip := utils.GetIP(r)
		h.WriteHandler.addEvent(lastSeenUpdate{NodeID: carve.NodeID, IP: ip, SeenAt: time.Now()})
	}
	// Prepare response
	response := types.CarveBlockResponse{Success: blockCarve}
	if env.DebugHTTP {
		log.Debug().Msgf("Response: %+v", response)
	}
	// Send response
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, response)
}

// FlagsHandler - Function to retrieve flags for osquery nodes, from osctrld
func (h *HandlersTLS) FlagsHandler(w http.ResponseWriter, r *http.Request) {
	var response []byte
	// Retrieve environment variable
	envVar := r.PathValue("env")
	if envVar == "" {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// To prevent abuse, check if the received UUID is valid
	if !utils.CheckUUID(envVar) {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// Get environment
	env, known, err := h.getEnv(r.Context(), envVar, "FlagsHandler")
	if err != nil {
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Debug HTTP if enabled
	if h.debugHTTPAll() {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Decode read POST body
	var t types.FlagsRequest
	body, err := readBody(w, r, maxBodyFlags)
	if err != nil {
		log.Err(err).Msg("error reading POST body")
		if !isMaxBytesError(err) {
			utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		}
		return
	}
	if err := json.Unmarshal(body, &t); err != nil {
		log.Err(err).Msg("error parsing POST body")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Check the secret; a wrong one is charged to the failure budget
	if !h.osctrldSecret(w, r, t.Secret, env, known) {
		return
	}
	flagsStr, err := h.Envs.NodeFlags(env, t.SecrefFile, t.CertFile, *h.OsqueryValues)
	if err != nil {
		log.Err(err).Msg("error generating flags")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	response = []byte(h.osctrldFlags(r.Context(), env, flagsStr, t))
	// Debug HTTP
	if env.DebugHTTP {
		log.Debug().Msgf("Flags: %s", string(response))
	}
	// Send response
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, response)
}

// validApplySHA256 matches the hex SHA-256 osctrld reports for applied flags.
var validApplySHA256 = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// osctrldApply returns the apply status osctrld reported, or nil when it is
// absent or malformed. It is untrusted node input.
func osctrldApply(a *types.OsctrldApplyStatus) *types.OsctrldApplyStatus {
	if a == nil {
		return nil
	}
	if (a.Result != "ok" && a.Result != "rejected") || !validApplySHA256.MatchString(a.SHA256) {
		log.Debug().Msgf("dropping malformed osctrld apply status (result %q)", a.Result)
		return nil
	}
	return a
}

// osctrldFlags records the fetch for the node osctrld names and returns the
// environment flags with that node's active override merged in. Without a
// flags overrides manager, or a valid UUID of a node in env, it returns base
// and records nothing. Any failure serves base, so a bad override can never
// break a node's flags fetch.
func (h *HandlersTLS) osctrldFlags(ctx context.Context, env environments.TLSEnvironment, base string, t types.FlagsRequest) string {
	if h.FlagsOverrides == nil || !utils.CheckUUID(t.UUID) {
		return base
	}
	node, err := h.Nodes.GetByUUIDEnv(t.UUID, env.ID)
	if err != nil {
		return base
	}
	now := time.Now()
	if err := h.FlagsOverrides.RecordFetch(node.UUID, env.ID, now, osctrldApply(t.Apply)); err != nil {
		log.Err(err).Msgf("node UUID: %s in %s environment: error recording osctrld flags fetch", node.UUID, env.Name)
	}
	o, err := h.FlagsOverrides.Active(ctx, node.UUID, env.ID, now)
	if err == nil && o != nil {
		if err = nodeconfig.ValidateFlagsOverride(o.Flags); err == nil {
			var merged string
			if merged, err = nodeconfig.MergeFlags(base, o.Flags); err == nil {
				return merged
			}
		}
	}
	if err != nil {
		log.Err(err).Msgf("node UUID: %s in %s environment: serving environment flags without node override", node.UUID, env.Name)
	}
	return base
}

// CertHandler - Function to retrieve certificate for osquery nodes, from osctrld
func (h *HandlersTLS) CertHandler(w http.ResponseWriter, r *http.Request) {
	var response []byte
	// Retrieve environment variable
	envVar := r.PathValue("env")
	if envVar == "" {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// To prevent abuse, check if the received UUID is valid
	if !utils.CheckUUID(envVar) {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// Get environment
	env, known, err := h.getEnv(r.Context(), envVar, "CertHandler")
	if err != nil {
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Debug HTTP if enabled
	if h.debugHTTPAll() {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Decode read POST body
	var t types.CertRequest
	body, err := readBody(w, r, maxBodyCert)
	if err != nil {
		log.Err(err).Msg("error reading POST body")
		if !isMaxBytesError(err) {
			utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		}
		return
	}
	if err := json.Unmarshal(body, &t); err != nil {
		log.Err(err).Msg("error parsing POST body")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Check the secret; a wrong one is charged to the failure budget
	if !h.osctrldSecret(w, r, t.Secret, env, known) {
		return
	}
	response = []byte(env.Certificate)
	// Debug HTTP
	if env.DebugHTTP {
		log.Debug().Msgf("Certificate: %s", string(response))
	}
	// Send response
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, response)
}

// VerifyHandler - Function to verify status of enrolled osquery nodes, from osctrld
func (h *HandlersTLS) VerifyHandler(w http.ResponseWriter, r *http.Request) {
	var response types.VerifyResponse
	// Retrieve environment variable
	envVar := r.PathValue("env")
	if envVar == "" {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// To prevent abuse, check if the received UUID is valid
	if !utils.CheckUUID(envVar) {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// Get environment
	env, known, err := h.getEnv(r.Context(), envVar, "VerifyHandler")
	if err != nil {
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Debug HTTP if enabled
	if h.debugHTTPAll() {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Decode read POST body
	var t types.VerifyRequest
	body, err := readBody(w, r, maxBodyVerify)
	if err != nil {
		log.Err(err).Msg("error reading POST body")
		if !isMaxBytesError(err) {
			utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		}
		return
	}
	if err := json.Unmarshal(body, &t); err != nil {
		log.Err(err).Msg("error parsing POST body")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Check the secret; a wrong one is charged to the failure budget
	if !h.osctrldSecret(w, r, t.Secret, env, known) {
		return
	}
	flagsStr, err := h.Envs.NodeFlags(env, t.SecrefFile, t.CertFile, *h.OsqueryValues)
	if err != nil {
		log.Err(err).Msg("error generating flags")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	response = types.VerifyResponse{
		Certificate:    env.Certificate,
		Flags:          h.osctrldFlags(r.Context(), env, flagsStr, types.FlagsRequest(t)),
		OsqueryVersion: h.osqueryVersion(),
		OsquerySHA256:  h.osquerySHA256(),
	}
	// Debug HTTP
	if env.DebugHTTP {
		log.Debug().Msgf("Certificate: %v", response)
	}
	// Send response
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, response)
}

// ScriptHandler - Function to retrieve enroll/remove script for osquery nodes, from osctrld
func (h *HandlersTLS) ScriptHandler(w http.ResponseWriter, r *http.Request) {
	var response []byte
	// Retrieve environment variable
	envVar := r.PathValue("env")
	if envVar == "" {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// To prevent abuse, check if the received UUID is valid
	if !utils.CheckUUID(envVar) {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// Get environment
	env, known, err := h.getEnv(r.Context(), envVar, "ScriptHandler")
	if err != nil {
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Retrieve and check action
	actionVar := r.PathValue("action")
	if actionVar == "" {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	if !validAction[actionVar] {
		log.Error().Msgf("invalid action: %s", actionVar)
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// Retrieve and check platform
	platformVar := r.PathValue("platform")
	if platformVar == "" {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	if !validPlatform[platformVar] {
		log.Error().Msgf("invalid platform: %s", platformVar)
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	if platformVar == settings.PlatformDarwin || platformVar == settings.PlatformLinux {
		actionVar += environments.ShellTarget
	} else {
		actionVar += environments.PowershellTarget
	}
	// Debug HTTP if enabled
	if h.debugHTTPAll() {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Decode read POST body
	var t types.ScriptRequest
	body, err := readBody(w, r, maxBodyScript)
	if err != nil {
		log.Err(err).Msg("error reading POST body")
		if !isMaxBytesError(err) {
			utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		}
		return
	}
	if err := json.Unmarshal(body, &t); err != nil {
		log.Err(err).Msg("error parsing POST body")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Check the secret; a wrong one is charged to the failure budget
	if !h.osctrldSecret(w, r, t.Secret, env, known) {
		return
	}
	script, err := environments.QuickAddScript("osctrl-"+env.Name, actionVar, env)
	if err != nil {
		log.Err(err).Msg("error preparing script")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	response = []byte(script)
	// Debug HTTP
	if env.DebugHTTP {
		log.Debug().Msgf("Script: %s", string(response))
	}
	// Send response
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, response)
}

// EnrollPackageHandler - Function to handle the endpoint for quick enrollment package download
func (h *HandlersTLS) EnrollPackageHandler(w http.ResponseWriter, r *http.Request) {
	// Retrieve environment variable
	envVar := r.PathValue("env")
	if envVar == "" {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// To prevent abuse, check if the received UUID is valid
	if !utils.CheckUUID(envVar) {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// Get environment
	env, known, err := h.getEnv(r.Context(), envVar, "EnrollPackageHandler")
	if err != nil {
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Debug HTTP if enabled
	if h.debugHTTPAll() {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Retrieve package
	packageVar := r.PathValue("package")
	if packageVar == "" {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// Check if requested package is valid
	if !validEnrollPackage[packageVar] {
		log.Error().Msgf("invalid package: %s", packageVar)
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// Retrieve SecretPath variable
	secretPath := r.PathValue("secretpath")
	if secretPath == "" {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// Check if provided SecretPath is valid and is not expired
	if !known || !h.checkValidEnrollSecretPath(env, secretPath) {
		utils.HTTPResponse(w, "", http.StatusForbidden, []byte(""))
		return
	}
	if !h.checkExpiredEnrollSecretPath(env) {
		utils.HTTPResponse(w, "", http.StatusForbidden, []byte(""))
		return
	}
	// Prepare download — try the new EnvironmentPackage table first, then
	// fall back to the legacy single-package fields for backward compat.
	var fDesc, fName, fPath string
	archVar := r.PathValue("arch")

	// Try the new package table.
	if h.Envs != nil {
		pkg, err := h.Envs.GetPackage(env.ID, packageVar, archVar)
		if err == nil && pkg.URL != "" {
			if strings.HasPrefix(pkg.URL, "https://") {
				http.Redirect(w, r, pkg.URL, http.StatusFound)
				return
			}
			fDesc = packageDescription(packageVar)
			fName = genPackageFilename(env.Name, packageVar, version.OsqueryVersion, version.OsctrlVersion)
			fPath, err = environments.PackageFilePath(enrollPackagesPath, env.Name, pkg.URL)
			if err == nil {
				goto serveFile
			}
		}
	}

	// Fall back to legacy single-package fields.
	switch packageVar {
	case settings.PackageDeb:
		if strings.HasPrefix(env.DebPackage, "https://") {
			http.Redirect(w, r, env.DebPackage, http.StatusFound)
			return
		}
		fDesc = "Enrolling DEB Package for Linux"
		fName = genPackageFilename(env.Name, settings.PackageDeb, version.OsqueryVersion, version.OsctrlVersion)
		fPath, err = environments.PackageFilePath(enrollPackagesPath, env.Name, env.DebPackage)
	case settings.PackageRpm:
		if strings.HasPrefix(env.RpmPackage, "https://") {
			http.Redirect(w, r, env.RpmPackage, http.StatusFound)
			return
		}
		fDesc = "Enrolling RPM Package for Linux"
		fName = genPackageFilename(env.Name, settings.PackageRpm, version.OsqueryVersion, version.OsctrlVersion)
		fPath, err = environments.PackageFilePath(enrollPackagesPath, env.Name, env.RpmPackage)
	case settings.PackagePkg:
		if strings.HasPrefix(env.PkgPackage, "https://") {
			http.Redirect(w, r, env.PkgPackage, http.StatusFound)
			return
		}
		fDesc = "Enrolling PKG Package for Mac"
		fName = genPackageFilename(env.Name, settings.PackagePkg, version.OsqueryVersion, version.OsctrlVersion)
		fPath, err = environments.PackageFilePath(enrollPackagesPath, env.Name, env.PkgPackage)
	case settings.PackageMsi:
		if strings.HasPrefix(env.MsiPackage, "https://") {
			http.Redirect(w, r, env.MsiPackage, http.StatusFound)
			return
		}
		fDesc = "Enrolling MSI Package for Windows"
		fName = genPackageFilename(env.Name, settings.PackageMsi, version.OsqueryVersion, version.OsctrlVersion)
		fPath, err = environments.PackageFilePath(enrollPackagesPath, env.Name, env.MsiPackage)
	}
	if err != nil {
		log.Err(err).Msg("invalid package path")
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
serveFile:
	// Initiate download
	fi, err := os.Stat(fPath)
	if err != nil {
		log.Err(err).Msgf("Error loading file for package %s", fPath)
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	utils.HTTPDownload(w, fDesc, fName, fi.Size())
	w.WriteHeader(http.StatusOK)
	var fileReader io.Reader
	fileReader, _ = os.Open(fPath)
	_, err = io.Copy(w, fileReader)
	if err != nil {
		log.Err(err).Msg("error copying file")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
}

// OsqueryConfigEndpointHandler - Function to handle the osquery configuration endpoint
func (h *HandlersTLS) OsqueryConfigEndpointHandler(w http.ResponseWriter, r *http.Request) {
	// Retrieve environment variable
	envVar := r.PathValue("env")
	if envVar == "" {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// To prevent abuse, check if the received UUID is valid
	if !utils.CheckUUID(envVar) {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	// Extract secret
	secretVar := r.PathValue("secret")
	if secretVar == "" {
		utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
		return
	}
	confirmed := false
	integrityCheck := false
	for _, confEndpoint := range *h.ConfigEndpoints {
		envMatch := confEndpoint.Environment == envVar
		secretMatch := subtle.ConstantTimeCompare([]byte(confEndpoint.Secret), []byte(secretVar)) == 1
		if envMatch && secretMatch {
			confirmed = true
			integrityCheck = confEndpoint.IntegrityCheck
		}
	}
	if !confirmed {
		utils.HTTPResponse(w, "", http.StatusForbidden, []byte(""))
		return
	}
	// If we are here, the secret is confirmed, so we can proceed to get the environment
	env, err := h.EnvCache.GetByUUID(r.Context(), envVar)
	if err != nil {
		log.Err(err).Msg("error getting environment")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Debug HTTP
	if h.debugHTTPAll() {
		utils.DebugHTTPDump(h.DebugHTTP, r, h.DebugHTTPConfig.ShowBody)
	}
	// Decode read POST body. Even though we cap the *decompressed*
	// configuration at 500 KiB below, the raw POST body also needs a cap —
	// otherwise an authenticated client (post-secret-check) can send an
	// arbitrarily large body and OOM the process. 2 MiB leaves ample
	// headroom for base64+gzip framing around a 500 KiB config.
	var o types.OsqueryConfigRequest
	body, err := readBody(w, r, maxBodyOsqueryConf)
	if err != nil {
		log.Err(err).Msg("error reading POST body")
		if !isMaxBytesError(err) {
			utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		}
		return
	}
	if err := json.Unmarshal(body, &o); err != nil {
		log.Err(err).Msg("error parsing POST body")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Decode base64 configuration
	configDecoded, err := base64.StdEncoding.DecodeString(o.Configuration)
	if err != nil {
		log.Err(err).Msg("error decoding base64 configuration")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Unzip configuration
	gzipReader, err := gzip.NewReader(bytes.NewReader(configDecoded))
	if err != nil {
		log.Err(err).Msg("error decoding gzip configuration")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	defer gzipReader.Close()
	const maxConfigSize = 500 * 1024
	limitedReader := io.LimitReader(gzipReader, maxConfigSize+1)
	configuration, err := io.ReadAll(limitedReader)
	if err != nil {
		log.Err(err).Msg("error reading unzipped configuration")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	if len(configuration) > maxConfigSize {
		log.Error().Msg("unzipped configuration is larger than 500KB")
		utils.HTTPResponse(w, "", http.StatusRequestEntityTooLarge, []byte(""))
		return
	}
	// Verify integrity of the configuration using the provided hash
	if integrityCheck {
		hash := sha256.Sum256(configuration)
		computedIntegrity := fmt.Sprintf("%x", hash)
		if o.Integrity != computedIntegrity {
			log.Warn().
				Str("expected_integrity", o.Integrity).
				Str("computed_integrity", computedIntegrity).
				Msg("configuration integrity check failed")
			utils.HTTPResponse(w, "", http.StatusBadRequest, []byte(""))
			return
		}
	}
	// Parse configuration
	cnf, err := h.Envs.GenStructConf(configuration)
	if err != nil {
		log.Err(err).Msg("error parsing configuration")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Update full configuration
	if err := h.Envs.UpdateConfiguration(env.UUID, cnf); err != nil {
		log.Err(err).Msg("error saving configuration")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	// Update all configuration parts
	if err := h.Envs.UpdateConfigurationParts(env.UUID, "config endpoint", cnf); err != nil {
		log.Err(err).Msg("error saving configuration parts")
		utils.HTTPResponse(w, "", http.StatusInternalServerError, []byte(""))
		return
	}
	response := TLSResponse{Message: "configuration saved successfully"}
	// Send response
	utils.HTTPResponse(w, utils.JSONApplicationUTF8, http.StatusOK, response)
}

// ingestPosture parses result log entries and feeds any posture-prefixed
// query results into the PostureManager.
func (h *HandlersTLS) ingestPosture(results []types.LogResultData, nodeUUID, environment string) {
	grouped := make(map[string][]json.RawMessage)
	var queryOrder []string
	for _, r := range results {
		if !posture.IsPostureQuery(r.Name) {
			continue
		}
		if _, ok := grouped[r.Name]; !ok {
			queryOrder = append(queryOrder, r.Name)
			grouped[r.Name] = []json.RawMessage{}
		}
		var rows []json.RawMessage
		trimmed := bytes.TrimSpace(r.Columns)
		switch {
		case len(trimmed) == 0:
			rows = []json.RawMessage{}
		case trimmed[0] == '[':
			if err := json.Unmarshal(trimmed, &rows); err != nil {
				log.Warn().Err(err).Str("query", r.Name).Msg("posture: failed to parse result rows")
				continue
			}
		default:
			rows = []json.RawMessage{json.RawMessage(trimmed)}
		}
		grouped[r.Name] = append(grouped[r.Name], rows...)
	}
	for _, queryName := range queryOrder {
		columns, err := json.Marshal(grouped[queryName])
		if err != nil {
			log.Warn().Err(err).Str("query", queryName).Msg("posture: failed to marshal grouped result")
			continue
		}
		if err := h.Posture.IngestResult(nodeUUID, environment, queryName, columns); err != nil {
			log.Warn().Err(err).Str("query", queryName).Msg("posture: failed to ingest result")
		}
	}
}

func packageDescription(pkgType string) string {
	switch pkgType {
	case settings.PackageDeb:
		return "Enrolling DEB Package for Linux"
	case settings.PackageRpm:
		return "Enrolling RPM Package for Linux"
	case settings.PackagePkg:
		return "Enrolling PKG Package for Mac"
	case settings.PackageMsi:
		return "Enrolling MSI Package for Windows"
	default:
		return "Enrolling Package"
	}
}
