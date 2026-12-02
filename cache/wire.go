// Copyright (c) 2026 bata94
// SPDX-License-Identifier: MIT WITH Commons-Clause

package cache

import (
	"encoding/binary"
	"log/slog"
	"time"

	"github.com/bata94/northstar/dns"
)

// encodeEntry serializes an entry into the versioned wire format shared by the
// Valkey and bbolt backends. It returns the encoded value and the TTL to apply
// (remaining lifetime plus staleAge). A nil value means the entry is already
// too old to store.
func encodeEntry(entry *Entry, staleAge time.Duration) ([]byte, time.Duration) {
	ttl := time.Until(entry.ExpiresAt) + staleAge
	if ttl <= 0 {
		return nil, 0
	}

	flags := entry.Flags
	if flags == 0 {
		flags = entry.RCode
		if entry.AuthenticData {
			flags |= dns.FlagAD
		}
	}
	msg := dns.Message{
		Header: dns.Header{
			Flags:   flags,
			ANCount: uint16(len(entry.Answers)),
			NSCount: uint16(len(entry.Authorities)),
			ARCount: uint16(len(entry.Additionals)),
		},
		Answers:     entry.Answers,
		Authorities: entry.Authorities,
		Additionals: entry.Additionals,
	}
	wireData := msg.Pack()

	buf := make([]byte, 25+len(wireData))
	buf[0] = valkeyValueVer2
	binary.BigEndian.PutUint64(buf[1:9], uint64(entry.ExpiresAt.UnixNano()))
	binary.BigEndian.PutUint64(buf[9:17], uint64(entry.HitCount.Load()))
	binary.BigEndian.PutUint64(buf[17:25], uint64(entry.LastHitAt().UnixNano()))
	copy(buf[25:], wireData)

	return buf, ttl
}

// decodeEntry decodes the versioned wire format produced by encodeEntry.
func decodeEntry(domain string, qtype uint16, data []byte) (*Entry, bool) {
	if len(data) < 9 {
		return nil, false
	}
	var expiresAt time.Time
	var hitCount int64
	var lastHitAt time.Time
	var wireData []byte

	switch data[0] {
	case valkeyValueVer2:
		if len(data) < 25 {
			return nil, false
		}
		expiresAt = time.Unix(0, int64(binary.BigEndian.Uint64(data[1:9])))
		hitCount = int64(binary.BigEndian.Uint64(data[9:17]))
		if lhNano := int64(binary.BigEndian.Uint64(data[17:25])); lhNano != 0 {
			lastHitAt = time.Unix(0, lhNano)
		}
		wireData = data[25:]
	case valkeyValueVer:
		expiresAt = time.Unix(0, int64(binary.BigEndian.Uint64(data[1:9])))
		wireData = data[9:]
	default:
		return nil, false
	}

	var msg dns.Message
	if err := msg.Parse(wireData); err != nil {
		slog.Error("Cache decode parse error", "domain", domain, "type", qtype, "error", err)
		return nil, false
	}

	return entryFromMessage(domain, qtype, &msg, expiresAt, hitCount, lastHitAt), true
}

func entryFromMessage(domain string, qtype uint16, msg *dns.Message, expiresAt time.Time, hitCount int64, lastHitAt time.Time) *Entry {
	entry := &Entry{
		Domain:        domain,
		QType:         qtype,
		RCode:         msg.Header.Flags & dns.RcodeMask,
		AuthenticData: msg.Header.Flags&dns.FlagAD != 0,
		Answers:       msg.Answers,
		Authorities:   msg.Authorities,
		Additionals:   msg.Additionals,
		ExpiresAt:     expiresAt,
	}
	entry.HitCount.Store(hitCount)
	if !lastHitAt.IsZero() {
		entry.SetLastHitAt(lastHitAt)
	}
	return entry
}
