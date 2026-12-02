package node

import (
	"os"
	"testing"
)

func TestInstanceID(t *testing.T) {
	id := InstanceID()
	if id == "" {
		t.Fatal("InstanceID is empty")
	}
	if id == "unknown" {
		t.Fatal("InstanceID generation failed")
	}
	if len(id) != 36 {
		t.Fatalf("InstanceID = %q, want 36-character UUID", id)
	}
	if again := InstanceID(); again != id {
		t.Fatalf("InstanceID changed between calls: %q vs %q", id, again)
	}
}

func TestNodeNameExplicit(t *testing.T) {
	if got := NodeName("edge-1"); got != "edge-1" {
		t.Fatalf("NodeName = %q, want edge-1", got)
	}
}

func TestNodeNameFallsBackToHostname(t *testing.T) {
	want, err := os.Hostname()
	if err != nil {
		t.Skipf("hostname unavailable: %v", err)
	}
	if got := NodeName(""); got != want {
		t.Fatalf("NodeName = %q, want hostname %q", got, want)
	}
}
