// Copyright (c) 2026 bata94
// SPDX-License-Identifier: MIT WITH Commons-Clause

package cache

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/valkey-io/valkey-go"
)

// tokenBucketScript refills and consumes a token atomically so that multiple
// northstar nodes sharing one Valkey instance enforce a single global bucket
// per client. KEYS[1] is the bucket key; ARGV are rate (tokens/s), burst,
// current time in milliseconds and the key TTL in seconds.
const tokenBucketScript = `
local key   = KEYS[1]
local rate  = tonumber(ARGV[1])
local burst = tonumber(ARGV[2])
local now   = tonumber(ARGV[3])
local ttl   = tonumber(ARGV[4])

local data   = redis.call("HMGET", key, "tokens", "ts")
local tokens = tonumber(data[1])
local ts     = tonumber(data[2])
if tokens == nil then
	tokens = burst
	ts     = now
end

local elapsed = (now - ts) / 1000.0
if elapsed > 0 then
	tokens = math.min(burst, tokens + elapsed * rate)
end

local allowed = 0
if tokens >= 1 then
	tokens = tokens - 1
	allowed = 1
end

redis.call("HSET", key, "tokens", tokens, "ts", now)
redis.call("EXPIRE", key, ttl)
return allowed
`

// ValkeyTokenBucket keeps token-bucket state in Valkey so rate limits are
// shared by every node pointing at the same instance.
type ValkeyTokenBucket struct {
	client valkey.Client
	script *valkey.Lua
	rate   int
	burst  int
	ttl    int
}

func NewValkeyTokenBucket(client valkey.Client, rate, burst int) *ValkeyTokenBucket {
	if rate < 1 {
		rate = 1
	}
	if burst < 1 {
		burst = rate
	}
	// A bucket that has been idle long enough to refill completely can expire
	// safely: a fresh key starts full again.
	ttl := int(math.Ceil(float64(burst)/float64(rate))) + 1
	if ttl < 2 {
		ttl = 2
	}
	return &ValkeyTokenBucket{
		client: client,
		script: valkey.NewLuaScript(tokenBucketScript),
		rate:   rate,
		burst:  burst,
		ttl:    ttl,
	}
}

func (b *ValkeyTokenBucket) TryConsume(ctx context.Context, clientIP string) (bool, error) {
	now := time.Now().UnixMilli()
	res := b.script.Exec(ctx, b.client,
		[]string{"northstar:tb:" + clientIP},
		[]string{
			fmt.Sprint(b.rate),
			fmt.Sprint(b.burst),
			fmt.Sprint(now),
			fmt.Sprint(b.ttl),
		},
	)
	allowed, err := res.AsInt64()
	if err != nil {
		return false, fmt.Errorf("valkey token bucket: %w", err)
	}
	return allowed == 1, nil
}

// Close is a no-op: the Valkey client is owned by the cache backend.
func (b *ValkeyTokenBucket) Close() error { return nil }

var _ TokenBucket = (*ValkeyTokenBucket)(nil)
