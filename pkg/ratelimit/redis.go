package ratelimit

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/rs/zerolog/log"
)

// Token-bucket scripts. ARGV: burst, tokens-per-millisecond, now-ms, ttl-ms.
var (
	redisAllowScript = redis.NewScript(`
local key = KEYS[1]
local burst = tonumber(ARGV[1])
local rate = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
local data = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(data[1])
local ts = tonumber(data[2])
if not tokens then tokens = burst; ts = now end
local elapsed = math.max(0, now - ts)
tokens = math.min(burst, tokens + elapsed * rate)
local allowed = 0
if tokens >= 1 then tokens = tokens - 1; allowed = 1 end
redis.call('HSET', key, 'tokens', tokens, 'ts', now)
redis.call('PEXPIRE', key, ttl)
return allowed
`)

	redisExhaustedScript = redis.NewScript(`
local key = KEYS[1]
local burst = tonumber(ARGV[1])
local rate = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
if redis.call('EXISTS', key) == 0 then return 0 end
local data = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(data[1])
local ts = tonumber(data[2])
if not tokens then return 0 end
local elapsed = math.max(0, now - ts)
tokens = math.min(burst, tokens + elapsed * rate)
redis.call('HSET', key, 'tokens', tokens, 'ts', now)
redis.call('PEXPIRE', key, ttl)
if tokens < 1 then return 1 end
return 0
`)

	redisConsumeScript = redis.NewScript(`
local key = KEYS[1]
local burst = tonumber(ARGV[1])
local rate = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
local data = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(data[1])
local ts = tonumber(data[2])
if not tokens then tokens = burst; ts = now end
local elapsed = math.max(0, now - ts)
tokens = math.min(burst, tokens + elapsed * rate)
local consumed = 0
if tokens >= 1 then tokens = tokens - 1; consumed = 1 end
redis.call('HSET', key, 'tokens', tokens, 'ts', now)
redis.call('PEXPIRE', key, ttl)
return consumed
`)

	redisReleaseLockScript = redis.NewScript(`
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
`)
)

const redisAttemptLockTTL = 2 * time.Second

func (l *Limiter) redisKey(key string) string {
	return l.redis.Key(l.redisPrefix + key)
}

func (l *Limiter) redisAttemptLockKey(key string) string {
	return l.redisKey(key) + ":lock"
}

func (l *Limiter) ratePerMillisecond() float64 {
	perMS := float64(l.rate) / 1000
	if perMS <= 0 {
		perMS = 1
	}
	return perMS
}

func (l *Limiter) redisTTLMillis() int64 {
	ttl := l.evictAfter.Milliseconds()
	if ttl <= 0 {
		ttl = time.Hour.Milliseconds()
	}
	return ttl
}

func (l *Limiter) redisAllow(key string) (bool, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	value, err := redisAllowScript.Run(ctx, l.redis, []string{l.redisKey(key)},
		l.burst, l.ratePerMillisecond(), time.Now().UnixMilli(), l.redisTTLMillis()).Int()
	if err != nil {
		l.warnRedis("allow", err)
		return false, false
	}
	return value == 1, true
}

func (l *Limiter) redisExhausted(key string) (bool, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	value, err := redisExhaustedScript.Run(ctx, l.redis, []string{l.redisKey(key)},
		l.burst, l.ratePerMillisecond(), time.Now().UnixMilli(), l.redisTTLMillis()).Int()
	if err != nil {
		l.warnRedis("exhausted", err)
		return false, false
	}
	return value == 1, true
}

func (l *Limiter) redisConsume(key string) (bool, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	value, err := redisConsumeScript.Run(ctx, l.redis, []string{l.redisKey(key)},
		l.burst, l.ratePerMillisecond(), time.Now().UnixMilli(), l.redisTTLMillis()).Int()
	if err != nil {
		l.warnRedis("consume", err)
		return false, false
	}
	return value == 1, true
}

// redisAttempt serializes the cheap secret check per key, then charges only a
// failed check. The lock prevents concurrent replicas from both spending the
// last token. A replica that cannot acquire the lock denies the request rather
// than falling back to a per-process budget that would be bypassable across
// replicas.
func (l *Limiter) redisAttempt(key string, check func() bool) (allowed, valid, ok bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	lockKey := l.redisAttemptLockKey(key)
	token := uuid.NewString()
	locked := false
	for i := 0; i < 50; i++ {
		acquired, err := l.redis.SetNX(ctx, lockKey, token, redisAttemptLockTTL).Result()
		if err != nil {
			l.warnRedis("lock", err)
			return false, false, false
		}
		if acquired {
			locked = true
			break
		}
		select {
		case <-ctx.Done():
			return false, false, true
		case <-time.After(2 * time.Millisecond):
		}
	}
	if !locked {
		return false, false, true
	}
	defer func() {
		releaseCtx, releaseCancel := context.WithTimeout(context.Background(), time.Second)
		defer releaseCancel()
		if err := redisReleaseLockScript.Run(releaseCtx, l.redis, []string{lockKey}, token).Err(); err != nil {
			l.warnRedis("unlock", err)
		}
	}()

	exhausted, ok := l.redisExhausted(key)
	if !ok {
		return false, false, false
	}
	if exhausted {
		return false, false, true
	}
	if check() {
		return true, true, true
	}
	if _, ok := l.redisConsume(key); !ok {
		return false, false, false
	}
	return true, false, true
}

// warnRedis rate-limits its own warnings so a Redis outage does not flood the
// service log on every request.
func (l *Limiter) warnRedis(operation string, err error) {
	now := time.Now().Unix()
	last := l.lastRedisWarn.Load()
	if now-last < 60 || !l.lastRedisWarn.CompareAndSwap(last, now) {
		return
	}
	log.Warn().Err(err).Str("operation", operation).Msg("rate limiter Redis unavailable; falling back to per-process memory")
}

// String is for diagnostics only; limiters are not serialized.
func (l *Limiter) String() string {
	if l == nil {
		return "ratelimit(nil)"
	}
	return fmt.Sprintf("ratelimit(burst=%d,redis=%t)", l.burst, l.redis != nil)
}
