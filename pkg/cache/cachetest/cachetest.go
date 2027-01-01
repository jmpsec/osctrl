// Package cachetest runs the tests of code that stores keys in Redis against a
// single node and a cluster, with a key prefix set.
package cachetest

import (
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/alicebob/miniredis/v2/server"
	"github.com/jmpsec/osctrl/pkg/cache"
	"github.com/jmpsec/osctrl/pkg/config"
)

// KeyPrefix is the prefix of every client Run passes.
const KeyPrefix = "deploy-a:"

// ClusterURLEnv names a disposable real cluster to test against as well. Give
// it a login limited to KeyPrefix, so a name without the prefix is refused.
const ClusterURLEnv = "OSCTRL_TEST_REDIS_CLUSTER_URL"

// Run calls fn with a client per kind of server. The in-memory servers fail
// the test when an osctrl key or channel arrives without the prefix.
func Run(t *testing.T, fn func(t *testing.T, client *cache.Client)) {
	t.Helper()
	for name, cluster := range map[string]bool{"single": false, "cluster": true} {
		t.Run(name, func(t *testing.T) {
			srv := miniredis.RunT(t)
			var prefixed atomic.Int64
			srv.Server().SetPreHook(func(c *server.Peer, cmd string, args ...string) bool {
				for _, arg := range args {
					if strings.HasPrefix(arg, "osctrl:") || strings.HasPrefix(arg, "nodeact:") {
						t.Errorf("%s uses %q without the key prefix", cmd, arg)
					}
					if strings.HasPrefix(arg, KeyPrefix) {
						prefixed.Add(1)
					}
				}
				if cmd == "BITFIELD" { // not in miniredis
					c.WriteLen(1)
					c.WriteInt(1)
					return true
				}
				return false
			})
			fn(t, connect(t, "redis://"+srv.Addr(), cluster))
			if prefixed.Load() == 0 {
				t.Error("no key with the prefix reached the server")
			}
		})
	}
	t.Run("real cluster", func(t *testing.T) {
		url := os.Getenv(ClusterURLEnv)
		if url == "" {
			t.Skip("set " + ClusterURLEnv + " to a disposable cluster")
		}
		fn(t, connect(t, url, true))
	})
}

func connect(t *testing.T, url string, cluster bool) *cache.Client {
	t.Helper()
	rm, err := cache.CreateRedisManager(config.YAMLConfigurationRedis{ConnectionString: url, Cluster: cluster, KeyPrefix: KeyPrefix})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rm.Client.Close() })
	return rm.Client
}
