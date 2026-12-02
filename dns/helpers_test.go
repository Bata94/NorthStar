// Copyright (c) 2026 bata94
// SPDX-License-Identifier: MIT WITH Commons-Clause

package dns

import (
	"bytes"
	"strings"
	"testing"
)

func TestEncodeName(t *testing.T) {
	tests := []struct {
		name string
		want []byte
	}{
		{"", []byte{0}},
		{".", []byte{0}},
		{"example.com.", []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}},
		{"example.com", []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}},
	}
	for _, tt := range tests {
		if got := EncodeName(tt.name); !bytes.Equal(got, tt.want) {
			t.Errorf("EncodeName(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestMessageMaxPayloadAndDO(t *testing.T) {
	msg := &Message{}
	if msg.MaxPayload() != 512 {
		t.Errorf("default MaxPayload = %d, want 512", msg.MaxPayload())
	}
	if msg.DO() {
		t.Error("default DO should be false")
	}

	msg.Additionals = []ResourceRecord{{Type: TypeOPT, Class: 1232, TTL: FlagDO}}
	if msg.MaxPayload() != 1232 {
		t.Errorf("MaxPayload = %d, want 1232", msg.MaxPayload())
	}
	if !msg.DO() {
		t.Error("DO should be true")
	}
}

func TestBuildErrorResponse(t *testing.T) {
	req := &Message{
		Header: Header{ID: 42, Flags: FlagRD | FlagAD, QDCount: 1},
		Questions: []Question{
			{Name: "example.com.", Type: TypeA, Class: ClassIN},
		},
	}

	resp := BuildErrorResponse(req, RcodeServfail, 4096)
	if resp.Header.ID != 42 {
		t.Errorf("ID = %d, want 42", resp.Header.ID)
	}
	if resp.Header.Flags&FlagQR == 0 {
		t.Error("QR should be set")
	}
	if resp.Header.Flags&FlagRD == 0 {
		t.Error("RD should be preserved")
	}
	if resp.Header.Flags&FlagAD != 0 {
		t.Error("AD should be cleared")
	}
	if resp.Header.Flags&RcodeMask != RcodeServfail {
		t.Errorf("rcode = %d, want %d", resp.Header.Flags&RcodeMask, RcodeServfail)
	}
	if resp.Header.ARCount != 1 || len(resp.Additionals) != 1 {
		t.Fatal("expected one OPT record")
	}
	if resp.Additionals[0].Type != TypeOPT || resp.Additionals[0].Class != 4096 {
		t.Errorf("unexpected OPT record: %+v", resp.Additionals[0])
	}
	if len(resp.Questions) != 1 || resp.Questions[0].Name != "example.com." {
		t.Error("question section should be echoed")
	}

	// maxPayload == 0 means no OPT record.
	bare := BuildErrorResponse(req, RcodeRefused, 0)
	if bare.Header.ARCount != 0 || len(bare.Additionals) != 0 {
		t.Error("expected no OPT record when maxPayload is zero")
	}
}

func TestTCPMessageRoundTrip(t *testing.T) {
	want := []byte{0xde, 0xad, 0xbe, 0xef}
	var buf bytes.Buffer
	if err := WriteMessageTCP(&buf, want); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != len(want)+2 {
		t.Errorf("framed length = %d, want %d", buf.Len(), len(want)+2)
	}
	got, err := ReadMessageTCP(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("round trip = %v, want %v", got, want)
	}
}

func TestReadMessageTCPTruncated(t *testing.T) {
	if _, err := ReadMessageTCP(bytes.NewReader([]byte{0x00, 0x05, 0x01})); err == nil {
		t.Error("expected error for truncated message")
	}
	if _, err := ReadMessageTCP(bytes.NewReader([]byte{0x00, 0x00})); err == nil {
		t.Error("expected error for empty message")
	}
}

func TestWriteMessageTCPTooLarge(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteMessageTCP(&buf, make([]byte, 0x10000)); err == nil {
		t.Error("expected error for oversized message")
	}
}

func TestRandomizeCase(t *testing.T) {
	const name = "www.Example.COM."
	for i := 0; i < 50; i++ {
		got := RandomizeCase(name)
		if len(got) != len(name) {
			t.Fatalf("length = %d, want %d", len(got), len(name))
		}
		if !strings.EqualFold(got, name) {
			t.Fatalf("RandomizeCase(%q) = %q, changes more than case", name, got)
		}
		if !strings.EqualFold(got, name) {
			t.Fatalf("byte changed beyond case: %q", got)
		}
	}
	if got := RandomizeCase("1234.:-_"); got != "1234.:-_" {
		t.Fatalf("non-letter name changed: %q", got)
	}
}
