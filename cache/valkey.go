// Copyright (c) 2026 bata94
// SPDX-License-Identifier: MIT WITH Commons-Clause

package cache

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/bata94/northstar/dns"
	"github.com/bata94/northstar/metrics"
	"github.com/valkey-io/valkey-go"
)

const (
	valkeyValueVer  byte = 0x01
	valkeyValueVer2 byte = 0x02
)

type Valkey struct {
	client      valkey.Client
	staleAge    time.Duration
	metrics     *metrics.Metrics
	lockOwnerID string
	evictions   atomic.Int64
}

func NewValkey(addr string, staleAge int, m *metrics.Metrics) (*Valkey, error) {
	client, err := valkey.NewClient(valkey.ClientOption{
		InitAddress: []string{addr},
	})
	if err != nil {
		return nil, fmt.Errorf("valkey new client: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if err := client.Do(pingCtx, client.B().Ping().Build()).Error(); err != nil {
		client.Close()
		return nil, fmt.Errorf("valkey ping: %w", err)
	}

	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		client.Close()
		return nil, fmt.Errorf("valkey lock owner id: %w", err)
	}
	return &Valkey{
		client:      client,
		staleAge:    time.Duration(staleAge) * time.Second,
		metrics:     m,
		lockOwnerID: fmt.Sprintf("%x", b),
	}, nil
}

func (v *Valkey) Get(ctx context.Context, domain string, qtype uint16) (*Entry, bool) {
	key := v.key(domain, qtype)

	data, err := v.client.Do(ctx, v.client.B().Get().Key(key).Build()).AsBytes()
	if err != nil {
		if !valkey.IsValkeyNil(err) {
			slog.Error("Valkey get error", "error", err)
		}
		return nil, false
	}
	if len(data) < 9 {
		return nil, false
	}

	if data[0] == valkeyValueVer || data[0] == valkeyValueVer2 {
		return decodeEntry(domain, qtype, data)
	}

	// Legacy format: raw DNS wire bytes with the expiry held only in the
	// Valkey TTL. Recover it with a TTL command.
	remaining, err := v.client.Do(ctx, v.client.B().Ttl().Key(key).Build()).AsInt64()
	if err != nil || remaining <= 0 {
		return nil, false
	}
	var msg dns.Message
	if err := msg.Parse(data); err != nil {
		slog.Error("Valkey parse error", "error", err)
		return nil, false
	}
	return entryFromMessage(domain, qtype, &msg, time.Now().Add(time.Duration(remaining)*time.Second), 0, time.Time{}), true
}

// NewTokenBucket returns a token bucket whose state is shared across every
// node using this Valkey instance.
func (v *Valkey) NewTokenBucket(rate, burst int) TokenBucket {
	return NewValkeyTokenBucket(v.client, rate, burst)
}

func (v *Valkey) Peek(ctx context.Context, domain string, qtype uint16) (*Entry, bool) {
	return v.Get(ctx, domain, qtype)
}

func (v *Valkey) Set(ctx context.Context, entry *Entry) error {
	buf, ttl := encodeEntry(entry, v.staleAge)
	if buf == nil {
		v.evictions.Add(1)
		if v.metrics != nil {
			v.metrics.CacheEvictionsTotal.WithLabelValues("valkey").Inc()
		}
		return nil
	}

	key := v.key(entry.Domain, entry.QType)
	secs := int64(ttl.Seconds())
	if secs < 1 {
		secs = 1
	}
	return v.client.Do(ctx, v.client.B().Set().Key(key).Value(string(buf)).ExSeconds(secs).Build()).Error()
}

func (v *Valkey) Warmup(ctx context.Context, dest Cache) error {
	var cursor uint64
	for {
		result := v.client.Do(ctx, v.client.B().Scan().Cursor(cursor).Match("northstar:*").Count(1000).Build())
		entry, err := result.AsScanEntry()
		if err != nil {
			return fmt.Errorf("valkey warmup scan: %w", err)
		}
		for _, key := range entry.Elements {
			data, err := v.client.Do(ctx, v.client.B().Get().Key(key).Build()).AsBytes()
			if err != nil {
				continue
			}
			domain, qtype := parseKey(key)
			if domain == "" {
				continue
			}
			entry, ok := decodeEntry(domain, qtype, data)
			if !ok || entry.Expired() {
				continue
			}
			if err := dest.Set(ctx, entry); err != nil {
				slog.Error("Valkey warmup set", "error", err)
			}
		}
		if entry.Cursor == 0 {
			break
		}
		cursor = entry.Cursor
	}
	return nil
}

func parseKey(key string) (string, uint16) {
	parts := split2(key, ":")
	if len(parts) < 3 {
		return "", 0
	}
	return parts[1], uint16(atoiOrZero(parts[2]))
}

func split2(s, sep string) []string {
	var result []string
	for i := 0; i < 2; i++ {
		idx := strings.Index(s, sep)
		if idx < 0 {
			result = append(result, s)
			return result
		}
		result = append(result, s[:idx])
		s = s[idx+len(sep):]
	}
	result = append(result, s)
	return result
}

func atoiOrZero(s string) int {
	n := 0
	_, _ = fmt.Sscanf(s, "%d", &n)
	return n
}

func (v *Valkey) Delete(ctx context.Context, domain string, qtype uint16) error {
	return v.client.Do(ctx, v.client.B().Del().Key(v.key(domain, qtype)).Build()).Error()
}

func (v *Valkey) DeleteDomain(ctx context.Context, domain string) error {
	var cursor uint64
	for {
		result := v.client.Do(ctx, v.client.B().Scan().Cursor(cursor).Match("northstar:"+domain+":*").Count(100).Build())
		entry, err := result.AsScanEntry()
		if err != nil {
			return err
		}
		if len(entry.Elements) > 0 {
			keys := make([]string, len(entry.Elements))
			copy(keys, entry.Elements)
			if err := v.client.Do(ctx, v.client.B().Del().Key(keys...).Build()).Error(); err != nil {
				return err
			}
		}
		if entry.Cursor == 0 {
			break
		}
		cursor = entry.Cursor
	}
	return nil
}

func (v *Valkey) Len() int {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// SCAN is incremental and does not block the server like KEYS does.
	var cursor uint64
	total := 0
	for {
		result := v.client.Do(ctx, v.client.B().Scan().Cursor(cursor).Match("northstar:*").Count(1000).Build())
		entry, err := result.AsScanEntry()
		if err != nil {
			slog.Error("Valkey len scan", "error", err)
			return total
		}
		total += len(entry.Elements)
		if entry.Cursor == 0 {
			return total
		}
		cursor = entry.Cursor
	}
}

func (v *Valkey) Evictions() int64 {
	return v.evictions.Load()
}

func (v *Valkey) Incr(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	val, err := v.client.Do(ctx, v.client.B().Incr().Key(key).Build()).AsInt64()
	if err != nil {
		return 0, err
	}
	if err := v.client.Do(ctx, v.client.B().Expire().Key(key).Seconds(int64(ttl.Seconds())).Build()).Error(); err != nil {
		return 0, err
	}
	return val, nil
}

func (v *Valkey) TryLock(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	err := v.client.Do(ctx, v.client.B().Set().Key(key).Value(v.lockOwnerID).Nx().Ex(ttl).Build()).Error()
	if err != nil {
		if valkey.IsValkeyNil(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (v *Valkey) Unlock(ctx context.Context, key string) error {
	script := valkey.NewLuaScript(`
		if redis.call("GET", KEYS[1]) == ARGV[1] then
			return redis.call("DEL", KEYS[1])
		end
		return 0
	`)
	return script.Exec(ctx, v.client, []string{key}, []string{v.lockOwnerID}).Error()
}

func (v *Valkey) Flush(ctx context.Context) error {
	var cursor uint64
	for {
		result := v.client.Do(ctx, v.client.B().Scan().Cursor(cursor).Match("northstar:*").Count(1000).Build())
		entry, err := result.AsScanEntry()
		if err != nil {
			return err
		}
		if len(entry.Elements) > 0 {
			if err := v.client.Do(ctx, v.client.B().Del().Key(entry.Elements...).Build()).Error(); err != nil {
				return err
			}
		}
		if entry.Cursor == 0 {
			break
		}
		cursor = entry.Cursor
	}
	return nil
}

func (v *Valkey) Close() {
	v.client.Close()
}

func (v *Valkey) key(domain string, qtype uint16) string {
	return fmt.Sprintf("northstar:%s:%d", domain, qtype)
}

var _ Cache = (*Valkey)(nil)
