// Copyright (c) 2026 bata94
// SPDX-License-Identifier: MIT WITH Commons-Clause

package dns

import "net"

// FilterBlockedAddresses removes A/AAAA records whose address falls inside any
// of the given blocked networks (DNS-rebinding protection). It returns the
// filtered record list and the number of records removed. Records that are not
// A/AAAA records are passed through untouched.
func FilterBlockedAddresses(records []ResourceRecord, blocked []*net.IPNet) ([]ResourceRecord, int) {
	if len(blocked) == 0 {
		return records, 0
	}
	clean := records[:0]
	blockedCount := 0
	for _, rr := range records {
		var ip net.IP
		switch rr.Type {
		case TypeA:
			if len(rr.RData) != 4 {
				clean = append(clean, rr)
				continue
			}
			ip = net.IP(rr.RData)
		case TypeAAAA:
			if len(rr.RData) != 16 {
				clean = append(clean, rr)
				continue
			}
			ip = net.IP(rr.RData)
		default:
			clean = append(clean, rr)
			continue
		}
		if ipBlocked(ip, blocked) {
			blockedCount++
			continue
		}
		clean = append(clean, rr)
	}
	return clean, blockedCount
}

func ipBlocked(ip net.IP, blocked []*net.IPNet) bool {
	for _, n := range blocked {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}
