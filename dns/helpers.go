// Copyright (c) 2026 bata94
// SPDX-License-Identifier: MIT WITH Commons-Clause

package dns

import (
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"strings"
)

// RandomizeCase flips the case of ASCII letters in name at random, implementing
// the 0x20 DNS encoding used to make off-path response spoofing harder. The
// response validator compares names case-insensitively, so upstreams that
// normalize the case are still accepted.
func RandomizeCase(name string) string {
	b := []byte(name)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			if rand.IntN(2) == 0 {
				b[i] = c - ('a' - 'A')
			}
		case c >= 'A' && c <= 'Z':
			if rand.IntN(2) == 0 {
				b[i] = c + ('a' - 'A')
			}
		}
	}
	return string(b)
}

// TrimDot returns name without a single trailing dot. It is the canonical
// way to compare DNS names that may or may not be fully qualified.
func TrimDot(name string) string {
	return strings.TrimSuffix(name, ".")
}

// EncodeName encodes a domain name in uncompressed wire format.
func EncodeName(name string) []byte {
	name = TrimDot(name)
	if name == "" {
		return []byte{0}
	}
	var buf []byte
	for _, label := range strings.Split(name, ".") {
		if label == "" {
			continue
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	return append(buf, 0)
}

// MaxPayload returns the EDNS0 UDP payload size advertised by the request, or
// 512 when the request carries no OPT record.
func (m *Message) MaxPayload() uint16 {
	for _, rr := range m.Additionals {
		if rr.Type == TypeOPT {
			return rr.Class
		}
	}
	return 512
}

// DO reports whether the request carries an EDNS0 OPT record with the DNSSEC
// OK bit set.
func (m *Message) DO() bool {
	for _, rr := range m.Additionals {
		if rr.Type == TypeOPT {
			return rr.TTL&FlagDO != 0
		}
	}
	return false
}

// BuildErrorResponse builds a minimal response for req with the given RCODE.
// It mirrors the request's recursion/opcode flags, clears the AD bit and the
// incoming RCODE, and echoes the question section. When maxPayload is non-zero
// an OPT record advertising that size is appended.
func BuildErrorResponse(req *Message, rcode uint8, maxPayload uint16) *Message {
	flags := req.Header.Flags &^ (RcodeMask | FlagAD)
	flags |= FlagQR | uint16(rcode)&RcodeMask

	resp := &Message{
		Header: Header{
			ID:      req.Header.ID,
			Flags:   flags,
			QDCount: uint16(len(req.Questions)),
		},
		Questions: req.Questions,
	}
	if maxPayload > 0 {
		resp.Additionals = []ResourceRecord{{
			Name:  "",
			Type:  TypeOPT,
			Class: maxPayload,
		}}
		resp.Header.ARCount = 1
	}
	return resp
}

// ReadMessageTCP reads a single DNS message from r using the two-byte length
// prefix framing defined by RFC 1035 §4.2.2.
func ReadMessageTCP(r io.Reader) ([]byte, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	msgLen := binary.BigEndian.Uint16(lenBuf[:])
	if msgLen == 0 {
		return nil, errors.New("dns: empty TCP message")
	}
	data := make([]byte, msgLen)
	if _, err := io.ReadFull(r, data); err != nil {
		return nil, err
	}
	return data, nil
}

// WriteMessageTCP writes data to w with the two-byte length prefix framing
// defined by RFC 1035 §4.2.2.
func WriteMessageTCP(w io.Writer, data []byte) error {
	if len(data) > 0xFFFF {
		return errors.New("dns: TCP message too large")
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(data)))
	if _, err := w.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}
