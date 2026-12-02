package zone

import (
	"encoding/binary"
	"fmt"
	"log/slog"

	"github.com/bata94/northstar/dns"
)

func BuildResponse(req *dns.Message, zone *Zone, qname string, qtype uint16) *dns.Message {
	records, found := zone.Lookup(qname, qtype)
	return buildResponse(req, zone, qname, qtype, records, found || zone.LooksLikeAuthority(qname))
}

func BuildViewResponse(req *dns.Message, zone *Zone, qname string, qtype uint16, viewRecords []Record) *dns.Message {
	return buildResponse(req, zone, qname, qtype, viewRecords, len(viewRecords) > 0)
}

// buildResponse assembles an authoritative answer from a record source. When
// authority is false and no record matched, the response is NXDOMAIN;
// otherwise a present-but-empty name yields NODATA. It is shared by the plain
// and split-horizon (view) response paths.
func buildResponse(req *dns.Message, zone *Zone, qname string, qtype uint16, records []Record, authority bool) *dns.Message {
	flags := dns.FlagQR | dns.FlagAA | dns.FlagRD // authoritative; RA=0

	var answers []dns.ResourceRecord

	cnameRecords, hasCNAME := zone.Lookup(qname, dns.TypeCNAME)

	if len(records) > 0 {
		if qtype == dns.TypeCNAME || qtype == dns.TypeANY {
			answers = appendRecords(answers, records)
		} else {
			if hasCNAME {
				answers = appendRecords(answers, cnameRecords)
				if cr, ok := cnameRecords[0].(*CNAMERecord); ok {
					if cnameAnswers, cnameFound := zone.Lookup(cr.Target, qtype); cnameFound {
						answers = appendRecords(answers, cnameAnswers)
					}
				}
			}
			answers = appendRecords(answers, records)
		}
	} else if hasCNAME || authority {
		if hasCNAME {
			answers = appendRecords(answers, cnameRecords)
			if cr, ok := cnameRecords[0].(*CNAMERecord); ok {
				if cnameAnswers, cnameFound := zone.Lookup(cr.Target, qtype); cnameFound {
					answers = appendRecords(answers, cnameAnswers)
				}
			}
		}
	} else {
		flags |= dns.RcodeNXDOMAIN
	}

	// Always include SOA and NS in authority for completeness.
	authorities := appendAuthorityRecords(nil, zone)

	additionals := []dns.ResourceRecord{{
		Name:  "",
		Type:  dns.TypeOPT,
		Class: req.MaxPayload(),
	}}

	return &dns.Message{
		Header: dns.Header{
			ID:      req.Header.ID,
			Flags:   flags,
			QDCount: 1,
			ANCount: uint16(len(answers)),
			NSCount: uint16(len(authorities)),
			ARCount: uint16(len(additionals)),
		},
		Questions:   req.Questions,
		Answers:     answers,
		Authorities: authorities,
		Additionals: additionals,
	}
}

func appendRecords(dst []dns.ResourceRecord, records []Record) []dns.ResourceRecord {
	for _, r := range records {
		if rr, ok := recordToRR(r); ok {
			dst = append(dst, rr)
		}
	}
	return dst
}

func appendAuthorityRecords(dst []dns.ResourceRecord, zone *Zone) []dns.ResourceRecord {
	if soa := zone.SOA(); soa != nil {
		if rr, ok := recordToRR(soa); ok {
			dst = append(dst, rr)
		}
	}
	for _, ns := range zone.NS() {
		if rr, ok := recordToRR(ns); ok {
			dst = append(dst, rr)
		}
	}
	return dst
}

func BuildNXDOMAIN(req *dns.Message, zone *Zone, qname string) *dns.Message {
	var authorities []dns.ResourceRecord
	if soa := zone.SOA(); soa != nil {
		if rr, ok := recordToRR(soa); ok {
			authorities = append(authorities, rr)
		}
	}

	return &dns.Message{
		Header: dns.Header{
			ID:      req.Header.ID,
			Flags:   dns.FlagQR | dns.FlagAA | dns.FlagRD | dns.RcodeNXDOMAIN,
			QDCount: 1,
			ANCount: 0,
			NSCount: uint16(len(authorities)),
			ARCount: 1,
		},
		Questions:   req.Questions,
		Authorities: authorities,
		Additionals: []dns.ResourceRecord{{
			Name:  "",
			Type:  dns.TypeOPT,
			Class: req.MaxPayload(),
		}},
	}
}

// recordToRR converts a zone record to a wire-format resource record. It
// reports false (and logs) when the record cannot be encoded, so callers skip
// it instead of emitting an empty/type-0 RR.
func recordToRR(r Record) (dns.ResourceRecord, bool) {
	rdata, err := r.RData()
	if err != nil {
		slog.Error("Failed to encode zone record", "name", r.DNSName(), "type", r.DNSType(), "error", err)
		return dns.ResourceRecord{}, false
	}
	return dns.ResourceRecord{
		Name:     r.DNSName(),
		Type:     r.DNSType(),
		Class:    1,
		TTL:      r.TTL(),
		RDLength: uint16(len(rdata)),
		RData:    rdata,
	}, true
}

func BuildRefusedResponse(req *dns.Message) *dns.Message {
	return dns.BuildErrorResponse(req, dns.RcodeRefused, req.MaxPayload())
}

func RRSIGWireForm(rrset []dns.ResourceRecord, rrsigData []byte) ([]byte, error) {
	return buildRRSIGWire(rrset, rrsigData)
}

func buildRRSIGWire(rrset []dns.ResourceRecord, rrsigData []byte) ([]byte, error) {
	if len(rrsigData) < 18 {
		return nil, fmt.Errorf("rrsig data too short: %d bytes", len(rrsigData))
	}
	typeCovered := binary.BigEndian.Uint16(rrsigData[0:2])
	origTTL := binary.BigEndian.Uint32(rrsigData[4:8])
	signerName := extractSignerName(rrsigData)

	var buf []byte
	buf = dns.EncodeName(signerName)
	buf = binary.BigEndian.AppendUint16(buf, typeCovered)
	buf = binary.BigEndian.AppendUint16(buf, 1) // class IN
	buf = binary.BigEndian.AppendUint32(buf, origTTL)
	for _, rr := range rrset {
		buf = canonicalRR(buf, &rr)
	}
	return buf, nil
}

func extractSignerName(data []byte) string {
	if len(data) <= 18 {
		return "."
	}
	off := 18
	if data[off] == 0 {
		return "."
	}
	result := ""
	for off < len(data) {
		if data[off] == 0 {
			break
		}
		labelLen := int(data[off])
		off++
		if off+labelLen > len(data) {
			return "."
		}
		result += string(data[off:off+labelLen]) + "."
		off += labelLen
		if result == "." {
			break
		}
	}
	return result
}

func canonicalRR(buf []byte, rr *dns.ResourceRecord) []byte {
	buf = append(buf, dns.EncodeName(rr.Name)...)
	buf = binary.BigEndian.AppendUint16(buf, rr.Type)
	buf = binary.BigEndian.AppendUint16(buf, rr.Class)
	buf = binary.BigEndian.AppendUint32(buf, rr.TTL)
	buf = binary.BigEndian.AppendUint16(buf, rr.RDLength)
	buf = append(buf, rr.RData...)
	return buf
}
