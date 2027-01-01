package main

import (
	"context"
	"time"

	"github.com/jmpsec/osctrl/pkg/cache"
	"github.com/jmpsec/osctrl/pkg/config"
	"github.com/jmpsec/osctrl/pkg/queries"
	"github.com/rs/zerolog/log"
	"github.com/spf13/viper"
)

// queryDispatchCache returns the osctrl-tls query dispatch cache when the DB
// configuration file has a redis section, so DB-mode query and carve runs clear
// the "no queries pending" hints as osctrl-api does (#1304). Without one, or if
// Redis does not answer, it returns nil: nodes then get the new query once the
// hint expires (2 minutes by default).
func queryDispatchCache(dbFile string) *queries.QueryDispatchCache {
	if dbFile == "" {
		return nil
	}
	v := viper.New()
	v.SetConfigFile(dbFile)
	v.SetConfigType(config.YAMLConfigType)
	if err := v.ReadInConfig(); err != nil {
		return nil
	}
	sub := v.Sub(cache.RedisKey)
	if sub == nil {
		return nil
	}
	var cfg config.YAMLConfigurationRedis
	if err := sub.Unmarshal(&cfg); err != nil {
		log.Warn().Err(err).Msg("invalid redis section, query dispatch cache not cleared")
		return nil
	}
	rm := &cache.RedisManager{Config: &cfg}
	client, err := rm.GetRedis()
	if err != nil {
		log.Warn().Err(err).Msg("invalid redis section, query dispatch cache not cleared")
		return nil
	}
	rm.Client = client
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := rm.CheckContext(ctx); err != nil {
		_ = rm.Client.Close()
		log.Warn().Err(err).Msg("redis unavailable, nodes may get new queries and carves up to 2 minutes late")
		return nil
	}
	return queries.NewQueryDispatchCache(rm.Client, 0)
}
