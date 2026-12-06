package handlers

import (
	"fmt"
	"slices"

	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/jmpsec/osctrl/pkg/queries"
	"github.com/jmpsec/osctrl/pkg/settings"
	"github.com/jmpsec/osctrl/pkg/tags"
	"github.com/jmpsec/osctrl/pkg/utils"
)

type ProcessingQuery struct {
	Envs      []string
	Platforms []string
	UUIDs     []string
	Hosts     []string
	Tags      []string
	EnvID     uint
}

type Managers struct {
	Settings *settings.Settings
	Envs     *environments.EnvManager
	Nodes    *nodes.NodeManager
	Tags     *tags.TagManager
}

type QueryTargetRecord struct {
	Type  string
	Value string
}

// CreateQueryCarve - Create On-demand Query or Carve, to be used in osctrl-api
func CreateQueryCarve(data ProcessingQuery, manager Managers, newQuery queries.DistributedQuery) ([]uint, error) {
	var expected []uint
	targetNodesID := []uint{}
	// No targets specified — default to all nodes in the environment
	if len(data.Envs) == 0 && len(data.Platforms) == 0 && len(data.UUIDs) == 0 && len(data.Hosts) == 0 && len(data.Tags) == 0 {
		env, err := manager.Envs.GetByID(data.EnvID)
		if err != nil {
			return targetNodesID, fmt.Errorf("error getting environment by ID: %w", err)
		}
		allNodes, err := manager.Nodes.GetByEnv(env.Name, nodes.AllNodes, 0)
		if err != nil {
			return targetNodesID, fmt.Errorf("error getting all nodes: %w", err)
		}
		for _, n := range allNodes {
			targetNodesID = append(targetNodesID, n.ID)
		}
		return targetNodesID, nil
	}
	// Drop empty selector entries so unset CLI values ([""]) preserve active selectors.
	// This runs after the empty-target check, so an all-blank request targets zero nodes.
	dropEmpty := func(values []string) []string {
		return slices.DeleteFunc(slices.Clone(values), func(v string) bool { return v == "" })
	}
	data.Envs = dropEmpty(data.Envs)
	data.Platforms = dropEmpty(data.Platforms)
	data.UUIDs = dropEmpty(data.UUIDs)
	data.Hosts = dropEmpty(data.Hosts)
	data.Tags = dropEmpty(data.Tags)
	// Selectors combine with AND: the first one sets the candidates and each
	// later one narrows them, so a selector that matches nothing leaves nothing.
	filtered := false
	narrow := func(ids []uint) {
		if !filtered {
			targetNodesID, filtered = ids, true
			return
		}
		targetNodesID = utils.Intersect(targetNodesID, ids)
	}
	// Environments target
	hoursByEnv := make(map[uint]int64)
	inactiveHours := func(envID uint) int64 {
		if hours, ok := hoursByEnv[envID]; ok {
			return hours
		}
		hours := manager.Settings.InactiveHours(envID)
		hoursByEnv[envID] = hours
		return hours
	}
	if len(data.Envs) > 0 {
		expected = []uint{}
		for _, e := range data.Envs {
			// Callers authorize each target env first (API: authorizeTargetEnvs;
			// the CLI runs with direct DB access and is trusted).
			if (e != "") && manager.Envs.Exists(e) {
				// An exact UUID match wins, so a UUID authorized by the
				// caller cannot re-resolve to an environment named like it.
				env, err := manager.Envs.GetByUUID(e)
				if err != nil {
					env, err = manager.Envs.Get(e)
				}
				if err != nil {
					return targetNodesID, fmt.Errorf("error getting environment: %w", err)
				}
				nodes, err := manager.Nodes.GetByEnv(env.Name, nodes.ActiveNodes, inactiveHours(env.ID))
				if err != nil {
					return targetNodesID, fmt.Errorf("error getting nodes by environment: %w", err)
				}
				for _, n := range nodes {
					expected = append(expected, n.ID)
				}
			}
		}
		narrow(expected)
	}
	// Platforms target
	if len(data.Platforms) > 0 {
		expected = []uint{}
		platforms, _ := manager.Nodes.GetEnvIDPlatforms(data.EnvID)
		for _, p := range data.Platforms {
			if (p != "") && utils.Contains(platforms, p) {
				nodes, err := manager.Nodes.GetByPlatform(data.EnvID, p, nodes.ActiveNodes, inactiveHours(data.EnvID))
				if err != nil {
					return targetNodesID, fmt.Errorf("error getting nodes by platform: %w", err)
				}
				for _, n := range nodes {
					expected = append(expected, n.ID)
				}
			}
		}
		narrow(expected)
	}
	// UUIDs target
	if len(data.UUIDs) > 0 {
		expected = []uint{}
		for _, u := range data.UUIDs {
			if u != "" {
				node, err := manager.Nodes.GetByUUIDEnv(u, data.EnvID)
				if err != nil {
					return targetNodesID, fmt.Errorf("error getting node %s and failed to create node query for it: %w", u, err)
				}
				expected = append(expected, node.ID)
			}
		}
		narrow(expected)
	}
	// Hostnames target
	if len(data.Hosts) > 0 {
		expected = []uint{}
		for _, _h := range data.Hosts {
			if _h != "" {
				node, err := manager.Nodes.GetByIdentifierEnv(_h, data.EnvID)
				if err != nil {
					return targetNodesID, fmt.Errorf("error getting node %s and failed to create node query for it: %w", _h, err)
				}
				expected = append(expected, node.ID)
			}
		}
		narrow(expected)
	}
	// Tags target
	if len(data.Tags) > 0 {
		expected = []uint{}
		for _, _t := range data.Tags {
			if _t != "" {
				exist, tag := manager.Tags.ExistsGet(tags.GetStrTagName(_t), data.EnvID)
				if exist {
					tagged, err := manager.Tags.GetTaggedNodes(tag)
					if err != nil {
						return targetNodesID, fmt.Errorf("error getting tagged nodes for tag %s: %w", _t, err)
					}
					for _, tn := range tagged {
						expected = append(expected, tn.NodeID)
					}
				}
			}
		}
		narrow(expected)
	}
	return targetNodesID, nil
}

func BuildQueryTargetRecords(data ProcessingQuery, manager Managers) ([]QueryTargetRecord, error) {
	targets := []QueryTargetRecord{}
	appendTargets := func(targetType string, values []string) {
		for _, value := range values {
			if value != "" {
				targets = append(targets, QueryTargetRecord{Type: targetType, Value: value})
			}
		}
	}

	appendTargets(nodes.EnvironmentSelector, data.Envs)
	appendTargets(nodes.PlatformSelector, data.Platforms)
	appendTargets("uuid", data.UUIDs)
	appendTargets("host", data.Hosts)
	appendTargets("tag", data.Tags)

	if len(targets) > 0 {
		return targets, nil
	}

	env, err := manager.Envs.GetByID(data.EnvID)
	if err != nil {
		return nil, fmt.Errorf("error getting environment by ID: %w", err)
	}

	return []QueryTargetRecord{{Type: nodes.EnvironmentSelector, Value: env.Name}}, nil
}
