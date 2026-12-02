// Copyright (c) 2026 bata94
// SPDX-License-Identifier: MIT WITH Commons-Clause

package dns

// DNS header flag bits (RFC 1035 §4.1.1).
const (
	FlagQR uint16 = 0x8000 // Query/Response
	FlagAA uint16 = 0x0400 // Authoritative Answer
	FlagTC uint16 = 0x0200 // TrunCated
	FlagRD uint16 = 0x0100 // Recursion Desired
	FlagRA uint16 = 0x0080 // Recursion Available
	FlagAD uint16 = 0x0020 // Authentic Data
	FlagCD uint16 = 0x0010 // Checking Disabled

	RcodeMask uint16 = 0x000F
)

// FlagDO is the EDNS0 DNSSEC OK bit in the OPT record TTL field.
const FlagDO uint32 = 0x00008000
