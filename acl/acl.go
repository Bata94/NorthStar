package acl

import (
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/bata94/northstar/config"
)

type Rule struct {
	Name     string
	Action   string // allow, refuse, drop, route
	Subnet   *net.IPNet
	Zone     string // domain suffix, empty = any
	Protocol string // udp, tcp, empty = any
	Upstream string // for route action, empty = any
}

type RuleSet struct {
	mu    sync.RWMutex
	rules []*Rule
}

func NewRuleSet(configs []config.ACLConfig) (*RuleSet, error) {
	rs := &RuleSet{}
	for _, c := range configs {
		rule, err := ruleFromConfig(c)
		if err != nil {
			return nil, fmt.Errorf("acl %q: %w", c.Name, err)
		}
		rs.rules = append(rs.rules, rule)
	}
	return rs, nil
}

func ruleFromConfig(c config.ACLConfig) (*Rule, error) {
	if c.Name == "" {
		return nil, fmt.Errorf("name is required")
	}
	switch c.Action {
	case "allow", "refuse", "drop", "route":
	default:
		return nil, fmt.Errorf("invalid action %q", c.Action)
	}
	if c.Protocol != "" && c.Protocol != "udp" && c.Protocol != "tcp" {
		return nil, fmt.Errorf("invalid protocol %q", c.Protocol)
	}

	rule := &Rule{
		Name:     c.Name,
		Action:   c.Action,
		Zone:     normalizeZone(c.Zone),
		Protocol: c.Protocol,
		Upstream: c.Upstream,
	}

	if c.Subnet != "" {
		_, ipnet, err := net.ParseCIDR(c.Subnet)
		if err != nil {
			return nil, fmt.Errorf("invalid subnet %q: %w", c.Subnet, err)
		}
		rule.Subnet = ipnet
	}

	return rule, nil
}

// normalizeZone lowercases and strips the trailing dot from a domain name.
func normalizeZone(zone string) string {
	zone = strings.ToLower(zone)
	return strings.TrimSuffix(zone, ".")
}

// normalizeQueryName prepares a query name for zone matching: lowercase
// and no trailing dot, so both the rule and the query are in the same form.
func normalizeQueryName(name string) string {
	name = strings.ToLower(name)
	return strings.TrimSuffix(name, ".")
}

// zoneMatches reports whether name equals zone or is a subdomain of it,
// using a label boundary so that zone "example.com" matches
// "www.example.com" but not "badexample.com".
func zoneMatches(name, zone string) bool {
	if zone == "" {
		return true
	}
	if name == zone {
		return true
	}
	return strings.HasSuffix(name, "."+zone)
}

func (rs *RuleSet) Match(clientIP string, domain string, protocol string) *Rule {
	rs.mu.RLock()
	defer rs.mu.RUnlock()

	ip := net.ParseIP(clientIP)
	if ip == nil {
		return nil
	}
	domain = normalizeQueryName(domain)

	for _, rule := range rs.rules {
		if rule.Subnet != nil && !rule.Subnet.Contains(ip) {
			continue
		}
		if !zoneMatches(domain, rule.Zone) {
			continue
		}
		if rule.Protocol != "" && rule.Protocol != protocol {
			continue
		}
		return rule
	}
	return nil
}

func (rs *RuleSet) MatchUpstream(clientIP string, domain string, protocol string, upstreamName string) *Rule {
	if upstreamName == "" {
		return rs.Match(clientIP, domain, protocol)
	}

	rs.mu.RLock()
	defer rs.mu.RUnlock()

	ip := net.ParseIP(clientIP)
	if ip == nil {
		return nil
	}
	domain = normalizeQueryName(domain)

	for _, rule := range rs.rules {
		if rule.Subnet != nil && !rule.Subnet.Contains(ip) {
			continue
		}
		if !zoneMatches(domain, rule.Zone) {
			continue
		}
		if rule.Protocol != "" && rule.Protocol != protocol {
			continue
		}
		if rule.Upstream != "" && rule.Upstream != upstreamName {
			continue
		}
		return rule
	}
	return nil
}

func (rs *RuleSet) Rules() []*Rule {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	return rs.rules
}

func (rs *RuleSet) Replace(rules []*Rule) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.rules = rules
}
