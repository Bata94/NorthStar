package dhcp

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestParseISCLeases(t *testing.T) {
	data := `
# The format of this file is documented in the dhcpd.leases(5) manual page.
lease 192.168.1.100 {
  starts 6 2024/01/06 12:00:00;
  ends 0 2024/01/07 12:00:00;
  cltt 6 2024/01/06 12:00:00;
  binding state active;
  next binding state free;
  hardware ethernet 00:11:22:33:44:55;
  uid "\001\000\021\042\063\104\125";
  client-hostname "desktop";
}
lease 192.168.1.101 {
  starts 6 2024/01/06 13:00:00;
  ends 0 2024/01/07 13:00:00;
  binding state active;
  hardware ethernet aa:bb:cc:dd:ee:ff;
  client-hostname "laptop.lan";
}
`
	leases, err := ParseLeasesFile(strings.NewReader(data), "isc")
	if err != nil {
		t.Fatalf("ParseLeasesFile failed: %v", err)
	}
	if len(leases) != 2 {
		t.Fatalf("expected 2 leases, got %d", len(leases))
	}

	first := leases[0]
	if !first.IP.Equal(net.ParseIP("192.168.1.100")) {
		t.Errorf("IP = %v, want 192.168.1.100", first.IP)
	}
	if first.Hostname != "desktop" {
		t.Errorf("Hostname = %q, want desktop", first.Hostname)
	}
	if first.MAC != "00:11:22:33:44:55" {
		t.Errorf("MAC = %q, want 00:11:22:33:44:55", first.MAC)
	}
	wantStart := time.Date(2024, 1, 6, 12, 0, 0, 0, time.UTC)
	if !first.Starts.Equal(wantStart) {
		t.Errorf("Starts = %v, want %v", first.Starts, wantStart)
	}
	wantEnd := time.Date(2024, 1, 7, 12, 0, 0, 0, time.UTC)
	if !first.Ends.Equal(wantEnd) {
		t.Errorf("Ends = %v, want %v", first.Ends, wantEnd)
	}

	if leases[1].Hostname != "laptop.lan" {
		t.Errorf("Hostname = %q, want laptop.lan", leases[1].Hostname)
	}
}

func TestParseISCLeasesLastBlockWins(t *testing.T) {
	data := `
lease 192.168.1.100 {
  starts 6 2024/01/06 12:00:00;
  ends 0 2024/01/07 12:00:00;
  binding state active;
  hardware ethernet 00:11:22:33:44:55;
  client-hostname "old-name";
}
lease 192.168.1.100 {
  starts 0 2024/01/07 12:00:00;
  ends 1 2024/01/08 12:00:00;
  binding state active;
  hardware ethernet 00:11:22:33:44:55;
  client-hostname "new-name";
}
`
	leases, err := ParseLeasesFile(strings.NewReader(data), "isc")
	if err != nil {
		t.Fatal(err)
	}
	if len(leases) != 1 {
		t.Fatalf("expected 1 lease, got %d", len(leases))
	}
	if leases[0].Hostname != "new-name" {
		t.Errorf("Hostname = %q, want new-name (last block wins)", leases[0].Hostname)
	}
}

func TestParseISCLeasesSkipsFree(t *testing.T) {
	data := `
lease 192.168.1.100 {
  starts 6 2024/01/06 12:00:00;
  ends 0 2024/01/07 12:00:00;
  binding state active;
  hardware ethernet 00:11:22:33:44:55;
  client-hostname "desktop";
}
lease 192.168.1.100 {
  starts 0 2024/01/07 12:00:00;
  ends never;
  binding state free;
  hardware ethernet 00:11:22:33:44:55;
  client-hostname "desktop";
}
`
	leases, err := ParseLeasesFile(strings.NewReader(data), "isc")
	if err != nil {
		t.Fatal(err)
	}
	if len(leases) != 0 {
		t.Errorf("expected free lease to be skipped, got %d leases", len(leases))
	}
}

func TestParseISCLeasesIgnoresGarbage(t *testing.T) {
	data := `this is not a lease
lease not-an-ip {
  binding state active;
}
lease 10.0.0.5 {
  starts 2024/01/06 12:00:00;
  ends 2024/01/07 12:00:00;
  binding state active;
  client-hostname "no-mac";
}
`
	leases, err := ParseLeasesFile(strings.NewReader(data), "isc")
	if err != nil {
		t.Fatal(err)
	}
	if len(leases) != 1 {
		t.Fatalf("expected 1 lease, got %d", len(leases))
	}
	if leases[0].Hostname != "no-mac" {
		t.Errorf("Hostname = %q, want no-mac", leases[0].Hostname)
	}
}

func TestParseISCLeasesNeverExpires(t *testing.T) {
	data := `
lease 10.0.0.9 {
  starts 2024/01/06 12:00:00;
  ends never;
  binding state active;
  hardware ethernet 00:11:22:33:44:66;
  client-hostname "always";
}
`
	leases, err := ParseLeasesFile(strings.NewReader(data), "isc")
	if err != nil {
		t.Fatal(err)
	}
	if len(leases) != 1 {
		t.Fatalf("expected 1 lease, got %d", len(leases))
	}
	if leases[0].Expired() {
		t.Fatal("lease with ends never must not be expired")
	}
}
