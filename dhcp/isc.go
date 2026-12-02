package dhcp

import (
	"bufio"
	"io"
	"net"
	"strings"
	"time"
)

// ISCParser parses ISC dhcpd lease files (usually /var/lib/dhcp/dhcpd.leases).
// The file is a journal: the same address may appear in several blocks, so the
// last complete block for an address wins. Blocks that mark the address as
// free or abandoned are discarded.
type ISCParser struct{}

type iscLeaseBlock struct {
	ip       net.IP
	hostname string
	mac      string
	starts   time.Time
	ends     time.Time
	state    string
}

func (ISCParser) Parse(r io.Reader) ([]Lease, error) {
	byIP := make(map[string]*iscLeaseBlock)
	var order []string

	var current *iscLeaseBlock
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		if current == nil {
			if ip, ok := parseISCLeaseStart(line); ok {
				current = &iscLeaseBlock{ip: ip}
			}
			continue
		}

		if line == "}" {
			key := current.ip.String()
			if _, seen := byIP[key]; !seen {
				order = append(order, key)
			}
			byIP[key] = current
			current = nil
			continue
		}

		parseISCField(current, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	leases := make([]Lease, 0, len(order))
	for _, key := range order {
		b := byIP[key]
		if b.mac == "" && b.hostname == "" {
			continue
		}
		if b.state == "free" || b.state == "abandoned" || b.state == "released" {
			continue
		}
		leases = append(leases, Lease{
			Hostname: b.hostname,
			IP:       b.ip,
			MAC:      b.mac,
			Starts:   b.starts,
			Ends:     b.ends,
		})
	}
	return leases, nil
}

// parseISCLeaseStart matches `lease 192.0.2.10 {`.
func parseISCLeaseStart(line string) (net.IP, bool) {
	rest, ok := strings.CutPrefix(line, "lease ")
	if !ok {
		return nil, false
	}
	rest = strings.TrimSpace(strings.TrimSuffix(rest, "{"))
	ip := net.ParseIP(rest)
	if ip == nil {
		return nil, false
	}
	return ip, true
}

func parseISCField(b *iscLeaseBlock, line string) {
	field, value, ok := strings.Cut(line, " ")
	if !ok {
		return
	}
	value = strings.TrimSuffix(strings.TrimSpace(value), ";")

	switch field {
	case "starts":
		if value == "never" {
			b.starts = time.Now()
		} else if t, ok := parseISCTime(value); ok {
			b.starts = t
		}
	case "ends":
		if value == "never" {
			// ISC uses "never" for an infinite lease.
			b.ends = time.Unix(1<<62, 0)
		} else if t, ok := parseISCTime(value); ok {
			b.ends = t
		}
	case "hardware":
		// hardware ethernet 00:11:22:33:44:55;
		if mac, ok := strings.CutPrefix(value, "ethernet "); ok {
			b.mac = strings.TrimSpace(mac)
		}
	case "client-hostname":
		b.hostname = unquoteISC(value)
	case "binding":
		// binding state active;
		if state, ok := strings.CutPrefix(value, "state "); ok {
			b.state = strings.TrimSpace(state)
		}
	}
}

// parseISCTime parses the ISC lease timestamp forms:
//
//	4 2024/01/06 12:34:56
//	2024/01/06 12:34:56
//
// The leading weekday is ignored; ISC writes timestamps in UTC.
func parseISCTime(value string) (time.Time, bool) {
	fields := strings.Fields(value)
	if len(fields) == 3 {
		fields = fields[1:] // drop weekday
	}
	if len(fields) != 2 {
		return time.Time{}, false
	}
	t, err := time.ParseInLocation("2006/01/02 15:04:05", fields[0]+" "+fields[1], time.UTC)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

func unquoteISC(value string) string {
	value = strings.TrimSpace(value)
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		value = value[1 : len(value)-1]
	}
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] == '\\' && i+1 < len(value) {
			i++
			switch value[i] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case '"', '\\':
				b.WriteByte(value[i])
			default:
				b.WriteByte(value[i])
			}
			continue
		}
		b.WriteByte(value[i])
	}
	return b.String()
}
