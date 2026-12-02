// Copyright (c) 2026 bata94
// SPDX-License-Identifier: MIT WITH Commons-Clause

package config

import (
	"fmt"
	"os"

	"go.yaml.in/yaml/v3"
)

type FileRPZConfig struct {
	Path   *string `yaml:"path"`
	Action *string `yaml:"action"`
}

type FileBlocklistURLConfig struct {
	URL             *string `yaml:"url"`
	RefreshInterval *int    `yaml:"refresh_interval"`
}

type FileBlockingHookConfig struct {
	Enabled         *bool                    `yaml:"enabled"`
	Priority        *int                     `yaml:"priority"`
	BlockAction     *string                  `yaml:"block_action"`
	SinkholeAddr    *string                  `yaml:"sinkhole_addr"`
	Blocklists      []string                 `yaml:"blocklists"`
	Allowlists      []string                 `yaml:"allowlists"`
	BlocklistURLs   []FileBlocklistURLConfig `yaml:"blocklist_urls"`
	DomainRPS       *int                     `yaml:"domain_rps"`
	RPZ             []FileRPZConfig          `yaml:"rpz"`
	StatsEnabled    *bool                    `yaml:"stats_enabled"`
	StatsMaxDomains *int                     `yaml:"stats_max_domains"`
	StatsMaxClients *int                     `yaml:"stats_max_clients"`
	StatsRetention  *int                     `yaml:"stats_retention"`
}

type FileTLSConfig struct {
	CertFile       *string `yaml:"cert_file"`
	KeyFile        *string `yaml:"key_file"`
	CAFile         *string `yaml:"ca_file"`
	MinVersion     *string `yaml:"min_version"`
	AutoSelfSigned *bool   `yaml:"auto_self_signed"`
}

type FileQMinimizerHookConfig struct {
	Enabled    *bool `yaml:"enabled"`
	Priority   *int  `yaml:"priority"`
	KeepLabels *int  `yaml:"keep_labels"`
}

type FileAnyQueryHookConfig struct {
	Enabled  *bool   `yaml:"enabled"`
	Priority *int    `yaml:"priority"`
	Action   *string `yaml:"action"`
}

type FileDns64HookConfig struct {
	Enabled  *bool   `yaml:"enabled"`
	Priority *int    `yaml:"priority"`
	Prefix   *string `yaml:"prefix"`
}

type FileEcsHookConfig struct {
	Enabled  *bool `yaml:"enabled"`
	Priority *int  `yaml:"priority"`
	PrefixV4 *int  `yaml:"prefix_v4"`
	PrefixV6 *int  `yaml:"prefix_v6"`
}

type FileDnssecHookConfig struct {
	Enabled     *bool   `yaml:"enabled"`
	Priority    *int    `yaml:"priority"`
	Validation  *string `yaml:"validation"`
	TrustAnchor *string `yaml:"trust_anchor"`
}

type FileQueryLogHookConfig struct {
	Enabled       *bool   `yaml:"enabled"`
	Priority      *int    `yaml:"priority"`
	File          *string `yaml:"file"`
	RetentionDays *int    `yaml:"retention_days"`
}

type FileSpecialDomainHookConfig struct {
	Enabled  *bool `yaml:"enabled"`
	Priority *int  `yaml:"priority"`
}

type FileTracingConfig struct {
	Enable      *bool    `yaml:"enable"`
	Endpoint    *string  `yaml:"endpoint"`
	ServiceName *string  `yaml:"service_name"`
	SampleRate  *float64 `yaml:"sample_rate"`
}

type FileHookConfig struct {
	RateLimiting         FileRateLimitHookConfig          `yaml:"rate_limiting"`
	TokenBucket          *FileTokenBucketHookConfig       `yaml:"token_bucket"`
	ResponseRateLimiting *FileResponseRateLimitHookConfig `yaml:"response_rate_limiting"`
	Blocking             *FileBlockingHookConfig          `yaml:"blocking"`
	QMinimizer           *FileQMinimizerHookConfig        `yaml:"qminimizer"`
	AnyQuery             *FileAnyQueryHookConfig          `yaml:"any_query"`
	Dns64                *FileDns64HookConfig             `yaml:"dns64"`
	ECS                  *FileEcsHookConfig               `yaml:"ecs"`
	Dnssec               *FileDnssecHookConfig            `yaml:"dnssec"`
	QueryLog             *FileQueryLogHookConfig          `yaml:"query_log"`
	SpecialDomain        *FileSpecialDomainHookConfig     `yaml:"special_domain"`
}

type FileRateLimitHookConfig struct {
	Enabled  *bool   `yaml:"enabled"`
	Priority *int    `yaml:"priority"`
	Rate     *int    `yaml:"rate"`
	Action   *string `yaml:"action"`
}

type FileResponseRateLimitHookConfig struct {
	Enabled  *bool   `yaml:"enabled"`
	Priority *int    `yaml:"priority"`
	Rate     *int    `yaml:"rate"`
	Slip     *int    `yaml:"slip"`
	Action   *string `yaml:"action"`
}

type FileTokenBucketHookConfig struct {
	Enabled  *bool   `yaml:"enabled"`
	Priority *int    `yaml:"priority"`
	Rate     *int    `yaml:"rate"`
	Burst    *int    `yaml:"burst"`
	Action   *string `yaml:"action"`
	Mode     *string `yaml:"mode"`
}

type FileUpstreamConfig struct {
	Name                  *string  `yaml:"name"`
	Address               *string  `yaml:"address"`
	Priority              *int     `yaml:"priority"`
	Timeout               *int     `yaml:"timeout"`
	TCPOnly               *bool    `yaml:"tcp_only"`
	TLS                   *bool    `yaml:"tls"`
	TLSServerName         *string  `yaml:"tls_server_name"`
	DoHURL                *string  `yaml:"doh_url"`
	DoQ                   *bool    `yaml:"doq"`
	HTTPProxyAddress      *string  `yaml:"http_proxy_address,omitempty"`
	HTTPProxyAuth         *string  `yaml:"http_proxy_auth,omitempty"`
	HTTP2Enabled          *bool    `yaml:"http2_enabled,omitempty"`
	MaxIdleConnsPerHost   *int     `yaml:"max_idle_conns_per_host,omitempty"`
	HealthCheck           *bool    `yaml:"health_check"`
	HealthInterval        *int     `yaml:"health_interval"`
	HealthTimeout         *int     `yaml:"health_timeout"`
	MaxFails              *int     `yaml:"max_fails"`
	Weight                *int     `yaml:"weight"`
	AdaptiveTimeoutFactor *float64 `yaml:"adaptive_timeout_factor"`
}

type FileConditionalRouteConfig struct {
	Domain   *string `yaml:"domain"`
	Upstream *string `yaml:"upstream"`
}

type FileForwardingZoneConfig struct {
	Domain    *string  `yaml:"domain"`
	Upstreams []string `yaml:"upstreams"`
	Mode      *string  `yaml:"mode,omitempty"`
}

type FileZoneRecordConfig struct {
	Name string  `yaml:"name"`
	Type string  `yaml:"type"`
	TTL  *uint32 `yaml:"ttl,omitempty"`

	IP         *string `yaml:"ip,omitempty"`
	Target     *string `yaml:"target,omitempty"`
	Preference *uint16 `yaml:"preference,omitempty"`
	Host       *string `yaml:"host,omitempty"`

	MName   *string `yaml:"mname,omitempty"`
	RName   *string `yaml:"rname,omitempty"`
	Serial  *uint32 `yaml:"serial,omitempty"`
	Refresh *uint32 `yaml:"refresh,omitempty"`
	Retry   *uint32 `yaml:"retry,omitempty"`
	Expire  *uint32 `yaml:"expire,omitempty"`
	Minimum *uint32 `yaml:"minimum,omitempty"`

	SRVPriority *uint16 `yaml:"srv_priority,omitempty"`
	SRVWeight   *uint16 `yaml:"srv_weight,omitempty"`
	SRVPort     *uint16 `yaml:"srv_port,omitempty"`
	SRVTarget   *string `yaml:"srv_target,omitempty"`

	TXTData *string `yaml:"txt_data,omitempty"`

	DNSKEYFlags     *uint16 `yaml:"dnskey_flags,omitempty"`
	DNSKEYAlgorithm *uint8  `yaml:"dnskey_algorithm,omitempty"`
	DNSKEYPublicKey *string `yaml:"dnskey_public_key,omitempty"`

	RRSIGTypeCovered *uint16 `yaml:"rrsig_type_covered,omitempty"`
	RRSIGAlgorithm   *uint8  `yaml:"rrsig_algorithm,omitempty"`
	RRSIGLabels      *uint8  `yaml:"rrsig_labels,omitempty"`
	RRSIGOriginalTTL *uint32 `yaml:"rrsig_original_ttl,omitempty"`
	RRSIGExpiration  *uint32 `yaml:"rrsig_expiration,omitempty"`
	RRSIGInception   *uint32 `yaml:"rrsig_inception,omitempty"`
	RRSIGKeyTag      *uint16 `yaml:"rrsig_key_tag,omitempty"`
	RRSIGSignerName  *string `yaml:"rrsig_signer_name,omitempty"`
	RRSIGSignature   *string `yaml:"rrsig_signature,omitempty"`

	NSECNextDomain *string   `yaml:"nsec_next_domain,omitempty"`
	NSECTypes      *[]uint16 `yaml:"nsec_types,omitempty"`
}

type FileZoneNSEC3Config struct {
	Enabled    *bool   `yaml:"enabled"`
	Iterations *uint16 `yaml:"iterations,omitempty"`
	Salt       *string `yaml:"salt,omitempty"`
	OptOut     *bool   `yaml:"opt_out,omitempty"`
}

type FileZoneDNSSECConfig struct {
	Enabled   *bool                `yaml:"enabled"`
	Algorithm *string              `yaml:"algorithm"`
	KeyFile   *string              `yaml:"key_file,omitempty"`
	ZSKFile   *string              `yaml:"zsk_file,omitempty"`
	NSEC3     *FileZoneNSEC3Config `yaml:"nsec3,omitempty"`
}

type FileZoneViewConfig struct {
	Name    *string                `yaml:"name"`
	Subnet  *string                `yaml:"subnet"`
	Records []FileZoneRecordConfig `yaml:"records,omitempty"`
}

type FileZoneRolloverConfig struct {
	Enabled    *bool `yaml:"enabled"`
	ZSKDays    *int  `yaml:"zsk_days,omitempty"`
	KSKDays    *int  `yaml:"ksk_days,omitempty"`
	Overlap    *int  `yaml:"overlap_days,omitempty"`
	PrePublish *int  `yaml:"pre_publish_days,omitempty"`
}

type FileZoneConfig struct {
	Name          *string                 `yaml:"name"`
	Records       []FileZoneRecordConfig  `yaml:"records,omitempty"`
	DNSSEC        *FileZoneDNSSECConfig   `yaml:"dnssec,omitempty"`
	Rollover      *FileZoneRolloverConfig `yaml:"rollover,omitempty"`
	Views         []FileZoneViewConfig    `yaml:"views,omitempty"`
	AllowTransfer []string                `yaml:"allow_transfer,omitempty"`
}

type FileACLConfig struct {
	Name     *string `yaml:"name"`
	Action   *string `yaml:"action"`
	Subnet   *string `yaml:"subnet,omitempty"`
	Zone     *string `yaml:"zone,omitempty"`
	Protocol *string `yaml:"protocol,omitempty"`
	Upstream *string `yaml:"upstream,omitempty"`
}

type FileDHCPConfig struct {
	Enabled      *bool   `yaml:"enabled"`
	LeaseFile    *string `yaml:"lease_file"`
	Format       *string `yaml:"format,omitempty"`
	Domain       *string `yaml:"domain,omitempty"`
	TTL          *int    `yaml:"ttl,omitempty"`
	PollInterval *int    `yaml:"poll_interval,omitempty"`
}

type FileEDNSConfig struct {
	PaddingBlockSize *int `yaml:"padding_block_size"`
}

type FileConfig struct {
	Mode                 *string                      `yaml:"mode"`
	NodeName             *string                      `yaml:"node_name"`
	NodeID               *string                      `yaml:"node_id"`
	DNSPort              *int                         `yaml:"dns_port"`
	UpstreamAddr         *string                      `yaml:"upstream"`
	Upstreams            []FileUpstreamConfig         `yaml:"upstreams"`
	ConditionalRoutes    []FileConditionalRouteConfig `yaml:"conditional_routes"`
	ForwardingZones      []FileForwardingZoneConfig   `yaml:"forwarding_zones,omitempty"`
	UpstreamConcurrency  *int                         `yaml:"upstream_concurrency"`
	CacheAddr            *string                      `yaml:"cache_addr"`
	CacheFile            *string                      `yaml:"cache_file"`
	Ipv4Disable          *bool                        `yaml:"ipv4_disable"`
	Ipv6Disable          *bool                        `yaml:"ipv6_disable"`
	TcpDisable           *bool                        `yaml:"tcp_disable"`
	RateLimit            *int                         `yaml:"rate_limit"`
	StaleAge             *int                         `yaml:"stale_age"`
	NegativeTTL          *int                         `yaml:"negative_ttl"`
	NegativeTTLMin       *int                         `yaml:"negative_ttl_min"`
	CacheWarmup          *bool                        `yaml:"cache_warmup"`
	CachePersistPath     *string                      `yaml:"cache_persist_path"`
	PrefetchEnable       *bool                        `yaml:"prefetch_enable"`
	PrefetchThreshold    *int                         `yaml:"prefetch_threshold"`
	PrefetchWindow       *int                         `yaml:"prefetch_window"`
	PrefetchInterval     *int                         `yaml:"prefetch_interval"`
	CacheMaxEntries      *int                         `yaml:"cache_max_entries"`
	TTLMin               *int                         `yaml:"ttl_min"`
	TTLMax               *int                         `yaml:"ttl_max"`
	UpstreamPoolSize     *int                         `yaml:"upstream_pool_size"`
	UpstreamPoolIdle     *int                         `yaml:"upstream_pool_idle"`
	LogLevel             *string                      `yaml:"log_level"`
	LogMode              *string                      `yaml:"log_mode"`
	LogDir               *string                      `yaml:"log_dir"`
	LogRetention         *int                         `yaml:"log_retention"`
	TimeZone             *string                      `yaml:"timezone"`
	MaxTCPConnsPerClient *int                         `yaml:"max_tcp_conns_per_client"`
	DebugEnable          *bool                        `yaml:"debug_enable"`
	MetricsEnable        *bool                        `yaml:"metrics_enable"`
	MetricsPort          *int                         `yaml:"metrics_port"`
	APIEnable            *bool                        `yaml:"api_enable"`
	APIPort              *int                         `yaml:"api_port"`
	APIKey               *string                      `yaml:"api_key"`
	DoTEnabled           *bool                        `yaml:"dot_enabled"`
	DoTPort              *int                         `yaml:"dot_port"`
	DoHEnabled           *bool                        `yaml:"doh_enabled"`
	DoHPort              *int                         `yaml:"doh_port"`
	DoQEnabled           *bool                        `yaml:"doq_enabled"`
	DoQPort              *int                         `yaml:"doq_port"`
	Dns64Prefix          *string                      `yaml:"dns64_prefix"`
	EcsPrefixV4          *int                         `yaml:"ecs_prefix_v4"`
	EcsPrefixV6          *int                         `yaml:"ecs_prefix_v6"`
	TLS                  *FileTLSConfig               `yaml:"tls"`
	Zones                []FileZoneConfig             `yaml:"zones,omitempty"`
	ReusePort            *bool                        `yaml:"reuse_port"`
	ReusePortWorkers     *int                         `yaml:"reuse_port_workers"`
	RateLimitFailClose   *bool                        `yaml:"rate_limit_fail_close"`
	ACLs                 []FileACLConfig              `yaml:"acls,omitempty"`
	DHCP                 *FileDHCPConfig              `yaml:"dhcp,omitempty"`
	Tracing              *FileTracingConfig           `yaml:"tracing"`
	Hooks                *FileHookConfig              `yaml:"hooks"`
	EDNS                 *FileEDNSConfig              `yaml:"edns,omitempty"`
}

func loadFile(path string) (*FileConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var fc FileConfig
	if err := yaml.Unmarshal(data, &fc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &fc, nil
}

func fileUpstreamToConfig(src *FileUpstreamConfig) UpstreamConfig {
	var dst UpstreamConfig
	if src.Name != nil {
		dst.Name = *src.Name
	}
	if src.Address != nil {
		dst.Address = *src.Address
	}
	if src.Priority != nil {
		dst.Priority = *src.Priority
	}
	if src.Timeout != nil {
		dst.Timeout = *src.Timeout
	}
	if src.TCPOnly != nil {
		dst.TCPOnly = *src.TCPOnly
	}
	if src.TLS != nil {
		dst.TLS = *src.TLS
	}
	if src.TLSServerName != nil {
		dst.TLSServerName = *src.TLSServerName
	}
	if src.DoHURL != nil {
		dst.DoHURL = *src.DoHURL
	}
	if src.DoQ != nil {
		dst.DoQ = *src.DoQ
	}
	if src.HealthCheck != nil {
		dst.HealthCheck = *src.HealthCheck
	}
	if src.HealthInterval != nil {
		dst.HealthInterval = *src.HealthInterval
	}
	if src.HealthTimeout != nil {
		dst.HealthTimeout = *src.HealthTimeout
	}
	if src.MaxFails != nil {
		dst.MaxFails = *src.MaxFails
	}
	if src.Weight != nil {
		dst.Weight = *src.Weight
	}
	if src.AdaptiveTimeoutFactor != nil {
		dst.AdaptiveTimeoutFactor = *src.AdaptiveTimeoutFactor
	}
	if src.HTTPProxyAddress != nil {
		dst.HTTPProxyAddress = *src.HTTPProxyAddress
	}
	if src.HTTPProxyAuth != nil {
		dst.HTTPProxyAuth = *src.HTTPProxyAuth
	}
	if src.HTTP2Enabled != nil {
		dst.HTTP2Enabled = src.HTTP2Enabled
	}
	if src.MaxIdleConnsPerHost != nil {
		dst.MaxIdleConnsPerHost = *src.MaxIdleConnsPerHost
	}
	return dst
}

func fileForwardingZoneToConfig(src FileForwardingZoneConfig) ForwardingZoneConfig {
	dst := ForwardingZoneConfig{
		Upstreams: src.Upstreams,
	}
	if src.Domain != nil {
		dst.Domain = *src.Domain
	}
	if src.Mode != nil {
		dst.Mode = *src.Mode
	}
	return dst
}

func applyFileConfig(cfg *Config, fc *FileConfig) {
	if fc.Mode != nil {
		cfg.Mode = *fc.Mode
	}
	if fc.NodeName != nil {
		cfg.NodeName = *fc.NodeName
	}
	if fc.NodeID != nil {
		cfg.NodeID = *fc.NodeID
	}
	if fc.DNSPort != nil {
		cfg.DNSPort = *fc.DNSPort
	}
	if fc.UpstreamAddr != nil {
		cfg.UpstreamAddr = *fc.UpstreamAddr
	}
	if len(fc.Upstreams) > 0 {
		cfg.Upstreams = make([]UpstreamConfig, len(fc.Upstreams))
		for i := range fc.Upstreams {
			cfg.Upstreams[i] = fileUpstreamToConfig(&fc.Upstreams[i])
		}
	}
	if len(fc.ConditionalRoutes) > 0 {
		cfg.ConditionalRoutes = make([]ConditionalRouteConfig, len(fc.ConditionalRoutes))
		for i := range fc.ConditionalRoutes {
			if fc.ConditionalRoutes[i].Domain != nil {
				cfg.ConditionalRoutes[i].Domain = *fc.ConditionalRoutes[i].Domain
			}
			if fc.ConditionalRoutes[i].Upstream != nil {
				cfg.ConditionalRoutes[i].Upstream = *fc.ConditionalRoutes[i].Upstream
			}
		}
	}

	if len(fc.ForwardingZones) > 0 {
		cfg.ForwardingZones = make([]ForwardingZoneConfig, len(fc.ForwardingZones))
		for i := range fc.ForwardingZones {
			cfg.ForwardingZones[i] = fileForwardingZoneToConfig(fc.ForwardingZones[i])
		}
	}

	if fc.CacheAddr != nil {
		cfg.CacheAddr = *fc.CacheAddr
	}
	if fc.CacheFile != nil {
		cfg.CacheFile = *fc.CacheFile
	}
	if fc.Ipv4Disable != nil {
		cfg.Ipv4Disable = *fc.Ipv4Disable
	}
	if fc.Ipv6Disable != nil {
		cfg.Ipv6Disable = *fc.Ipv6Disable
	}
	if fc.TcpDisable != nil {
		cfg.TcpDisable = *fc.TcpDisable
	}
	if fc.RateLimit != nil {
		cfg.RateLimit = *fc.RateLimit
	}
	if fc.StaleAge != nil {
		cfg.StaleAge = *fc.StaleAge
	}
	if fc.NegativeTTL != nil {
		cfg.NegativeTTL = *fc.NegativeTTL
	}
	if fc.NegativeTTLMin != nil {
		cfg.NegativeTTLMin = *fc.NegativeTTLMin
	}
	if fc.CacheWarmup != nil {
		cfg.CacheWarmup = *fc.CacheWarmup
	}
	if fc.CachePersistPath != nil {
		cfg.CachePersistPath = *fc.CachePersistPath
	}
	if fc.PrefetchEnable != nil {
		cfg.PrefetchEnable = *fc.PrefetchEnable
	}
	if fc.PrefetchThreshold != nil {
		cfg.PrefetchThreshold = *fc.PrefetchThreshold
	}
	if fc.PrefetchWindow != nil {
		cfg.PrefetchWindow = *fc.PrefetchWindow
	}
	if fc.PrefetchInterval != nil {
		cfg.PrefetchInterval = *fc.PrefetchInterval
	}
	if fc.CacheMaxEntries != nil {
		cfg.CacheMaxEntries = *fc.CacheMaxEntries
	}
	if fc.TTLMin != nil {
		cfg.TTLMin = *fc.TTLMin
	}
	if fc.TTLMax != nil {
		cfg.TTLMax = *fc.TTLMax
	}
	if fc.UpstreamPoolSize != nil {
		cfg.UpstreamPoolSize = *fc.UpstreamPoolSize
	}
	if fc.UpstreamPoolIdle != nil {
		cfg.UpstreamPoolIdle = *fc.UpstreamPoolIdle
	}
	if fc.UpstreamConcurrency != nil {
		cfg.UpstreamConcurrency = *fc.UpstreamConcurrency
	}
	if fc.LogLevel != nil {
		cfg.LogLevel = *fc.LogLevel
	}
	if fc.LogMode != nil {
		cfg.LogMode = *fc.LogMode
	}
	if fc.LogDir != nil {
		cfg.LogDir = *fc.LogDir
	}
	if fc.LogRetention != nil {
		cfg.LogRetention = *fc.LogRetention
	}
	if fc.TimeZone != nil {
		cfg.TimeZone = *fc.TimeZone
	}
	if fc.MaxTCPConnsPerClient != nil {
		cfg.MaxTCPConnsPerClient = *fc.MaxTCPConnsPerClient
	}
	if fc.DebugEnable != nil {
		cfg.DebugEnable = *fc.DebugEnable
	}
	if fc.ReusePort != nil {
		cfg.ReusePort = *fc.ReusePort
	}
	if fc.ReusePortWorkers != nil {
		cfg.ReusePortWorkers = *fc.ReusePortWorkers
	}
	if fc.RateLimitFailClose != nil {
		cfg.RateLimitFailClose = *fc.RateLimitFailClose
	}
	if fc.Tracing != nil {
		if fc.Tracing.Enable != nil {
			cfg.Tracing.Enable = *fc.Tracing.Enable
		}
		if fc.Tracing.Endpoint != nil {
			cfg.Tracing.Endpoint = *fc.Tracing.Endpoint
		}
		if fc.Tracing.ServiceName != nil {
			cfg.Tracing.ServiceName = *fc.Tracing.ServiceName
		}
		if fc.Tracing.SampleRate != nil {
			cfg.Tracing.SampleRate = *fc.Tracing.SampleRate
		}
	}
	if fc.DHCP != nil {
		if fc.DHCP.Enabled != nil {
			cfg.DHCP.Enabled = *fc.DHCP.Enabled
		}
		if fc.DHCP.LeaseFile != nil {
			cfg.DHCP.LeaseFile = *fc.DHCP.LeaseFile
		}
		if fc.DHCP.Format != nil {
			cfg.DHCP.Format = *fc.DHCP.Format
		}
		if fc.DHCP.Domain != nil {
			cfg.DHCP.Domain = *fc.DHCP.Domain
		}
		if fc.DHCP.TTL != nil {
			cfg.DHCP.TTL = uint32(*fc.DHCP.TTL)
		}
		if fc.DHCP.PollInterval != nil {
			cfg.DHCP.PollInterval = *fc.DHCP.PollInterval
		}
	}
	if fc.MetricsEnable != nil {
		cfg.MetricsEnable = *fc.MetricsEnable
	}
	if fc.MetricsPort != nil {
		cfg.MetricsPort = *fc.MetricsPort
	}
	if fc.APIEnable != nil {
		cfg.APIEnable = *fc.APIEnable
	}
	if fc.APIPort != nil {
		cfg.APIPort = *fc.APIPort
	}
	if fc.APIKey != nil {
		cfg.APIKey = *fc.APIKey
	}
	if fc.DoTEnabled != nil {
		cfg.DoTEnabled = *fc.DoTEnabled
	}
	if fc.DoTPort != nil {
		cfg.DoTPort = *fc.DoTPort
	}
	if fc.DoHEnabled != nil {
		cfg.DoHEnabled = *fc.DoHEnabled
	}
	if fc.DoHPort != nil {
		cfg.DoHPort = *fc.DoHPort
	}
	if fc.DoQEnabled != nil {
		cfg.DoQEnabled = *fc.DoQEnabled
	}
	if fc.DoQPort != nil {
		cfg.DoQPort = *fc.DoQPort
	}
	if fc.TLS != nil {
		if fc.TLS.CertFile != nil {
			cfg.TLS.CertFile = *fc.TLS.CertFile
		}
		if fc.TLS.KeyFile != nil {
			cfg.TLS.KeyFile = *fc.TLS.KeyFile
		}
		if fc.TLS.CAFile != nil {
			cfg.TLS.CAFile = *fc.TLS.CAFile
		}
		if fc.TLS.MinVersion != nil {
			cfg.TLS.MinVersion = *fc.TLS.MinVersion
		}
		if fc.TLS.AutoSelfSigned != nil {
			cfg.TLS.AutoSelfSigned = *fc.TLS.AutoSelfSigned
		}
	}
	if fc.Dns64Prefix != nil {
		cfg.Dns64Prefix = *fc.Dns64Prefix
	}
	if fc.EcsPrefixV4 != nil {
		cfg.EcsPrefixV4 = *fc.EcsPrefixV4
	}
	if fc.EcsPrefixV6 != nil {
		cfg.EcsPrefixV6 = *fc.EcsPrefixV6
	}
	if fc.EDNS != nil {
		if fc.EDNS.PaddingBlockSize != nil {
			cfg.EDNSPaddingBlockSize = *fc.EDNS.PaddingBlockSize
		}
	}
	if fc.Hooks != nil {
		if fc.Hooks.RateLimiting.Enabled != nil {
			cfg.Hooks.RateLimiting.Enabled = *fc.Hooks.RateLimiting.Enabled
		}
		if fc.Hooks.RateLimiting.Priority != nil {
			cfg.Hooks.RateLimiting.Priority = *fc.Hooks.RateLimiting.Priority
		}
		if fc.Hooks.RateLimiting.Rate != nil {
			cfg.Hooks.RateLimiting.Rate = *fc.Hooks.RateLimiting.Rate
		}
		if fc.Hooks.RateLimiting.Action != nil {
			cfg.Hooks.RateLimiting.Action = *fc.Hooks.RateLimiting.Action
		}
		if fc.Hooks.TokenBucket != nil {
			if fc.Hooks.TokenBucket.Enabled != nil {
				cfg.Hooks.TokenBucket.Enabled = *fc.Hooks.TokenBucket.Enabled
			}
			if fc.Hooks.TokenBucket.Priority != nil {
				cfg.Hooks.TokenBucket.Priority = *fc.Hooks.TokenBucket.Priority
			}
			if fc.Hooks.TokenBucket.Rate != nil {
				cfg.Hooks.TokenBucket.Rate = *fc.Hooks.TokenBucket.Rate
			}
			if fc.Hooks.TokenBucket.Burst != nil {
				cfg.Hooks.TokenBucket.Burst = *fc.Hooks.TokenBucket.Burst
			}
			if fc.Hooks.TokenBucket.Action != nil {
				cfg.Hooks.TokenBucket.Action = *fc.Hooks.TokenBucket.Action
			}
			if fc.Hooks.TokenBucket.Mode != nil {
				cfg.Hooks.TokenBucket.Mode = *fc.Hooks.TokenBucket.Mode
			}
		}
		if fc.Hooks.ResponseRateLimiting != nil {
			if fc.Hooks.ResponseRateLimiting.Enabled != nil {
				cfg.Hooks.ResponseRateLimiting.Enabled = *fc.Hooks.ResponseRateLimiting.Enabled
			}
			if fc.Hooks.ResponseRateLimiting.Priority != nil {
				cfg.Hooks.ResponseRateLimiting.Priority = *fc.Hooks.ResponseRateLimiting.Priority
			}
			if fc.Hooks.ResponseRateLimiting.Rate != nil {
				cfg.Hooks.ResponseRateLimiting.Rate = *fc.Hooks.ResponseRateLimiting.Rate
			}
			if fc.Hooks.ResponseRateLimiting.Slip != nil {
				cfg.Hooks.ResponseRateLimiting.Slip = *fc.Hooks.ResponseRateLimiting.Slip
			}
			if fc.Hooks.ResponseRateLimiting.Action != nil {
				cfg.Hooks.ResponseRateLimiting.Action = *fc.Hooks.ResponseRateLimiting.Action
			}
		}
		if fc.Hooks.QMinimizer != nil {
			if fc.Hooks.QMinimizer.Enabled != nil {
				cfg.Hooks.QMinimizer.Enabled = *fc.Hooks.QMinimizer.Enabled
			}
			if fc.Hooks.QMinimizer.Priority != nil {
				cfg.Hooks.QMinimizer.Priority = *fc.Hooks.QMinimizer.Priority
			}
			if fc.Hooks.QMinimizer.KeepLabels != nil {
				cfg.Hooks.QMinimizer.KeepLabels = *fc.Hooks.QMinimizer.KeepLabels
			}
		}
		if fc.Hooks.Blocking != nil {
			if fc.Hooks.Blocking.Enabled != nil {
				cfg.Hooks.Blocking.Enabled = *fc.Hooks.Blocking.Enabled
			}
			if fc.Hooks.Blocking.Priority != nil {
				cfg.Hooks.Blocking.Priority = *fc.Hooks.Blocking.Priority
			}
			if fc.Hooks.Blocking.BlockAction != nil {
				cfg.Hooks.Blocking.BlockAction = *fc.Hooks.Blocking.BlockAction
			}
			if fc.Hooks.Blocking.SinkholeAddr != nil {
				cfg.Hooks.Blocking.SinkholeAddr = *fc.Hooks.Blocking.SinkholeAddr
			}
			if len(fc.Hooks.Blocking.Blocklists) > 0 {
				cfg.Hooks.Blocking.Blocklists = fc.Hooks.Blocking.Blocklists
			}
			if len(fc.Hooks.Blocking.Allowlists) > 0 {
				cfg.Hooks.Blocking.Allowlists = fc.Hooks.Blocking.Allowlists
			}
			if fc.Hooks.Blocking.DomainRPS != nil {
				cfg.Hooks.Blocking.DomainRPS = *fc.Hooks.Blocking.DomainRPS
			}
			if len(fc.Hooks.Blocking.RPZ) > 0 {
				cfg.Hooks.Blocking.RPZ = make([]RPZConfig, len(fc.Hooks.Blocking.RPZ))
				for i, r := range fc.Hooks.Blocking.RPZ {
					if r.Path != nil {
						cfg.Hooks.Blocking.RPZ[i].Path = *r.Path
					}
					if r.Action != nil {
						cfg.Hooks.Blocking.RPZ[i].Action = *r.Action
					}
				}
			}
			if len(fc.Hooks.Blocking.BlocklistURLs) > 0 {
				cfg.Hooks.Blocking.BlocklistURLs = make([]BlocklistURLConfig, len(fc.Hooks.Blocking.BlocklistURLs))
				for i, u := range fc.Hooks.Blocking.BlocklistURLs {
					if u.URL != nil {
						cfg.Hooks.Blocking.BlocklistURLs[i].URL = *u.URL
					}
					if u.RefreshInterval != nil {
						cfg.Hooks.Blocking.BlocklistURLs[i].RefreshInterval = *u.RefreshInterval
					}
				}
			}
			if fc.Hooks.Blocking.StatsEnabled != nil {
				cfg.Hooks.Blocking.StatsEnabled = *fc.Hooks.Blocking.StatsEnabled
			}
			if fc.Hooks.Blocking.StatsMaxDomains != nil {
				cfg.Hooks.Blocking.StatsMaxDomains = *fc.Hooks.Blocking.StatsMaxDomains
			}
			if fc.Hooks.Blocking.StatsMaxClients != nil {
				cfg.Hooks.Blocking.StatsMaxClients = *fc.Hooks.Blocking.StatsMaxClients
			}
			if fc.Hooks.Blocking.StatsRetention != nil {
				cfg.Hooks.Blocking.StatsRetention = *fc.Hooks.Blocking.StatsRetention
			}
		}
		if fc.Hooks.AnyQuery != nil {
			if fc.Hooks.AnyQuery.Enabled != nil {
				cfg.Hooks.AnyQuery.Enabled = *fc.Hooks.AnyQuery.Enabled
			}
			if fc.Hooks.AnyQuery.Priority != nil {
				cfg.Hooks.AnyQuery.Priority = *fc.Hooks.AnyQuery.Priority
			}
			if fc.Hooks.AnyQuery.Action != nil {
				cfg.Hooks.AnyQuery.Action = *fc.Hooks.AnyQuery.Action
			}
		}
		if fc.Hooks.Dns64 != nil {
			if fc.Hooks.Dns64.Enabled != nil {
				cfg.Hooks.Dns64.Enabled = *fc.Hooks.Dns64.Enabled
			}
			if fc.Hooks.Dns64.Priority != nil {
				cfg.Hooks.Dns64.Priority = *fc.Hooks.Dns64.Priority
			}
			if fc.Hooks.Dns64.Prefix != nil {
				cfg.Hooks.Dns64.Prefix = *fc.Hooks.Dns64.Prefix
				cfg.Dns64Prefix = *fc.Hooks.Dns64.Prefix
			}
		}
		if fc.Hooks.ECS != nil {
			if fc.Hooks.ECS.Enabled != nil {
				cfg.Hooks.ECS.Enabled = *fc.Hooks.ECS.Enabled
			}
			if fc.Hooks.ECS.Priority != nil {
				cfg.Hooks.ECS.Priority = *fc.Hooks.ECS.Priority
			}
			if fc.Hooks.ECS.PrefixV4 != nil {
				cfg.Hooks.ECS.PrefixV4 = *fc.Hooks.ECS.PrefixV4
			}
			if fc.Hooks.ECS.PrefixV6 != nil {
				cfg.Hooks.ECS.PrefixV6 = *fc.Hooks.ECS.PrefixV6
			}
		}
		if fc.Hooks.Dnssec != nil {
			if fc.Hooks.Dnssec.Enabled != nil {
				cfg.Hooks.Dnssec.Enabled = *fc.Hooks.Dnssec.Enabled
			}
			if fc.Hooks.Dnssec.Priority != nil {
				cfg.Hooks.Dnssec.Priority = *fc.Hooks.Dnssec.Priority
			}
			if fc.Hooks.Dnssec.Validation != nil {
				cfg.Hooks.Dnssec.Validation = *fc.Hooks.Dnssec.Validation
			}
			if fc.Hooks.Dnssec.TrustAnchor != nil {
				cfg.Hooks.Dnssec.TrustAnchor = *fc.Hooks.Dnssec.TrustAnchor
			}
		}
		if fc.Hooks.QueryLog != nil {
			if fc.Hooks.QueryLog.Enabled != nil {
				cfg.Hooks.QueryLog.Enabled = *fc.Hooks.QueryLog.Enabled
			}
			if fc.Hooks.QueryLog.Priority != nil {
				cfg.Hooks.QueryLog.Priority = *fc.Hooks.QueryLog.Priority
			}
			if fc.Hooks.QueryLog.File != nil {
				cfg.Hooks.QueryLog.File = *fc.Hooks.QueryLog.File
			}
			if fc.Hooks.QueryLog.RetentionDays != nil {
				cfg.Hooks.QueryLog.RetentionDays = *fc.Hooks.QueryLog.RetentionDays
			}
		}
		if fc.Hooks.SpecialDomain != nil {
			if fc.Hooks.SpecialDomain.Enabled != nil {
				cfg.Hooks.SpecialDomain.Enabled = *fc.Hooks.SpecialDomain.Enabled
			}
			if fc.Hooks.SpecialDomain.Priority != nil {
				cfg.Hooks.SpecialDomain.Priority = *fc.Hooks.SpecialDomain.Priority
			}
		}
	}
}

func fileACLToConfig(fa FileACLConfig) ACLConfig {
	ac := ACLConfig{}
	if fa.Name != nil {
		ac.Name = *fa.Name
	}
	if fa.Action != nil {
		ac.Action = *fa.Action
	}
	if fa.Subnet != nil {
		ac.Subnet = *fa.Subnet
	}
	if fa.Zone != nil {
		ac.Zone = *fa.Zone
	}
	if fa.Protocol != nil {
		ac.Protocol = *fa.Protocol
	}
	if fa.Upstream != nil {
		ac.Upstream = *fa.Upstream
	}
	return ac
}

func fileZoneRecordToConfig(fr FileZoneRecordConfig) ZoneRecordConfig {
	zc := ZoneRecordConfig{
		Name: fr.Name,
		Type: fr.Type,
	}
	if fr.TTL != nil {
		zc.TTL = *fr.TTL
	}
	zc.IP = fr.IP
	zc.Target = fr.Target
	zc.Preference = fr.Preference
	zc.Host = fr.Host
	zc.MName = fr.MName
	zc.RName = fr.RName
	zc.Serial = fr.Serial
	zc.Refresh = fr.Refresh
	zc.Retry = fr.Retry
	zc.Expire = fr.Expire
	zc.Minimum = fr.Minimum
	zc.SRVPriority = fr.SRVPriority
	zc.SRVWeight = fr.SRVWeight
	zc.SRVPort = fr.SRVPort
	zc.SRVTarget = fr.SRVTarget
	zc.TXTData = fr.TXTData
	zc.DNSKEYFlags = fr.DNSKEYFlags
	zc.DNSKEYAlgorithm = fr.DNSKEYAlgorithm
	zc.DNSKEYPublicKey = fr.DNSKEYPublicKey
	zc.RRSIGTypeCovered = fr.RRSIGTypeCovered
	zc.RRSIGAlgorithm = fr.RRSIGAlgorithm
	zc.RRSIGLabels = fr.RRSIGLabels
	zc.RRSIGOriginalTTL = fr.RRSIGOriginalTTL
	zc.RRSIGExpiration = fr.RRSIGExpiration
	zc.RRSIGInception = fr.RRSIGInception
	zc.RRSIGKeyTag = fr.RRSIGKeyTag
	zc.RRSIGSignerName = fr.RRSIGSignerName
	zc.RRSIGSignature = fr.RRSIGSignature
	zc.NSECNextDomain = fr.NSECNextDomain
	zc.NSECTypes = fr.NSECTypes
	return zc
}
func configToFile(cfg *Config) *FileConfig {
	mode := cfg.Mode
	dnsPort := cfg.DNSPort
	upstream := cfg.UpstreamAddr
	cacheAddr := cfg.CacheAddr
	cacheFile := cfg.CacheFile
	ipv4Disable := cfg.Ipv4Disable
	ipv6Disable := cfg.Ipv6Disable
	tcpDisable := cfg.TcpDisable
	tls := cfg.TLS
	rateLimit := cfg.RateLimit
	staleAge := cfg.StaleAge
	negativeTTL := cfg.NegativeTTL
	negativeTTLMin := cfg.NegativeTTLMin
	cacheWarmup := cfg.CacheWarmup
	cachePersistPath := cfg.CachePersistPath
	prefetchEnable := cfg.PrefetchEnable
	prefetchThreshold := cfg.PrefetchThreshold
	prefetchWindow := cfg.PrefetchWindow
	prefetchInterval := cfg.PrefetchInterval
	cacheMaxEntries := cfg.CacheMaxEntries
	ttlMin := cfg.TTLMin
	ttlMax := cfg.TTLMax
	upstreamPoolSize := cfg.UpstreamPoolSize
	upstreamPoolIdle := cfg.UpstreamPoolIdle
	upstreamConcurrency := cfg.UpstreamConcurrency
	logLevel := cfg.LogLevel
	logMode := cfg.LogMode
	logDir := cfg.LogDir
	logRetention := cfg.LogRetention
	timeZone := cfg.TimeZone
	maxTCPConnsPerClient := cfg.MaxTCPConnsPerClient
	debugEnable := cfg.DebugEnable
	rateLimitFailClose := cfg.RateLimitFailClose
	tracingEnable := cfg.Tracing.Enable
	tracingEndpoint := cfg.Tracing.Endpoint
	tracingServiceName := cfg.Tracing.ServiceName
	tracingSampleRate := cfg.Tracing.SampleRate
	reusePort := cfg.ReusePort
	reusePortWorkers := cfg.ReusePortWorkers
	metricsEnable := cfg.MetricsEnable
	metricsPort := cfg.MetricsPort
	apiEnable := cfg.APIEnable
	apiPort := cfg.APIPort
	apiKey := cfg.APIKey
	dotEnabled := cfg.DoTEnabled
	dotPort := cfg.DoTPort
	dohEnabled := cfg.DoHEnabled
	dohPort := cfg.DoHPort
	doqEnabled := cfg.DoQEnabled
	doqPort := cfg.DoQPort
	dns64Prefix := cfg.Dns64Prefix
	ecsPrefixV4 := cfg.EcsPrefixV4
	ecsPrefixV6 := cfg.EcsPrefixV6
	dhcpEnabled := cfg.DHCP.Enabled
	dhcpLeaseFile := cfg.DHCP.LeaseFile
	dhcpFormat := cfg.DHCP.Format
	if dhcpFormat == "" {
		dhcpFormat = "dnsmasq"
	}
	dhcpDomain := cfg.DHCP.Domain
	dhcpTTL := int(cfg.DHCP.TTL)
	if dhcpTTL == 0 {
		dhcpTTL = 300
	}
	dhcpPollInterval := cfg.DHCP.PollInterval
	if dhcpPollInterval == 0 {
		dhcpPollInterval = 30
	}
	ednsPaddingBlockSize := cfg.EDNSPaddingBlockSize
	hookEnabled := cfg.Hooks.RateLimiting.Enabled
	hookPriority := cfg.Hooks.RateLimiting.Priority
	hookRate := cfg.Hooks.RateLimiting.Rate
	hookAction := cfg.Hooks.RateLimiting.Action

	tbEnabled := cfg.Hooks.TokenBucket.Enabled
	tbPriority := cfg.Hooks.TokenBucket.Priority
	tbRate := cfg.Hooks.TokenBucket.Rate
	tbBurst := cfg.Hooks.TokenBucket.Burst
	tbAction := cfg.Hooks.TokenBucket.Action
	tbMode := cfg.Hooks.TokenBucket.Mode

	rrlEnabled := cfg.Hooks.ResponseRateLimiting.Enabled
	rrlPriority := cfg.Hooks.ResponseRateLimiting.Priority
	rrlRate := cfg.Hooks.ResponseRateLimiting.Rate
	rrlSlip := cfg.Hooks.ResponseRateLimiting.Slip
	rrlAction := cfg.Hooks.ResponseRateLimiting.Action

	blockingEnabled := cfg.Hooks.Blocking.Enabled
	blockingPriority := cfg.Hooks.Blocking.Priority
	blockingAction := cfg.Hooks.Blocking.BlockAction
	blockingSinkhole := cfg.Hooks.Blocking.SinkholeAddr
	blockingLists := cfg.Hooks.Blocking.Blocklists
	blockingAllowlists := cfg.Hooks.Blocking.Allowlists
	blockingDomainRPS := cfg.Hooks.Blocking.DomainRPS
	blockingStatsEnabled := cfg.Hooks.Blocking.StatsEnabled
	blockingStatsMaxDomains := cfg.Hooks.Blocking.StatsMaxDomains
	blockingStatsMaxClients := cfg.Hooks.Blocking.StatsMaxClients
	blockingStatsRetention := cfg.Hooks.Blocking.StatsRetention

	qminEnabled := cfg.Hooks.QMinimizer.Enabled
	qminPriority := cfg.Hooks.QMinimizer.Priority
	qminKeepLabels := cfg.Hooks.QMinimizer.KeepLabels

	anyQueryEnabled := cfg.Hooks.AnyQuery.Enabled
	anyQueryPriority := cfg.Hooks.AnyQuery.Priority
	anyQueryAction := cfg.Hooks.AnyQuery.Action

	dns64HookEnabled := cfg.Hooks.Dns64.Enabled
	dns64HookPriority := cfg.Hooks.Dns64.Priority
	dns64HookPrefix := cfg.Hooks.Dns64.Prefix

	ecsHookEnabled := cfg.Hooks.ECS.Enabled
	ecsHookPriority := cfg.Hooks.ECS.Priority
	ecsHookPrefixV4 := cfg.Hooks.ECS.PrefixV4
	ecsHookPrefixV6 := cfg.Hooks.ECS.PrefixV6

	dnssecEnabled := cfg.Hooks.Dnssec.Enabled
	dnssecPriority := cfg.Hooks.Dnssec.Priority
	dnssecValidation := cfg.Hooks.Dnssec.Validation
	dnssecTrustAnchor := cfg.Hooks.Dnssec.TrustAnchor

	queryLogEnabled := cfg.Hooks.QueryLog.Enabled
	queryLogPriority := cfg.Hooks.QueryLog.Priority
	queryLogFile := cfg.Hooks.QueryLog.File
	queryLogRetention := cfg.Hooks.QueryLog.RetentionDays

	specialDomainEnabled := cfg.Hooks.SpecialDomain.Enabled
	specialDomainPriority := cfg.Hooks.SpecialDomain.Priority

	var fileUpstreams []FileUpstreamConfig
	for _, u := range cfg.Upstreams {
		name := u.Name
		addr := u.Address
		priority := u.Priority
		timeout := u.Timeout
		tcpOnly := u.TCPOnly
		tls := u.TLS
		tlsServerName := u.TLSServerName
		dohURL := u.DoHURL
		doq := u.DoQ
		httpProxyAddr := u.HTTPProxyAddress
		httpProxyAuth := u.HTTPProxyAuth
		maxIdle := u.MaxIdleConnsPerHost
		healthCheck := u.HealthCheck
		healthInterval := u.HealthInterval
		healthTimeout := u.HealthTimeout
		maxFails := u.MaxFails
		weight := u.Weight
		adaptiveFactor := u.AdaptiveTimeoutFactor
		fu := FileUpstreamConfig{
			Name:                  &name,
			Address:               &addr,
			Priority:              &priority,
			Timeout:               &timeout,
			TCPOnly:               &tcpOnly,
			TLS:                   &tls,
			TLSServerName:         &tlsServerName,
			DoHURL:                &dohURL,
			DoQ:                   &doq,
			HealthCheck:           &healthCheck,
			HealthInterval:        &healthInterval,
			HealthTimeout:         &healthTimeout,
			MaxFails:              &maxFails,
			Weight:                &weight,
			AdaptiveTimeoutFactor: &adaptiveFactor,
		}
		if httpProxyAddr != "" {
			fu.HTTPProxyAddress = &httpProxyAddr
		}
		if httpProxyAuth != "" {
			fu.HTTPProxyAuth = &httpProxyAuth
		}
		if u.HTTP2Enabled != nil {
			fu.HTTP2Enabled = u.HTTP2Enabled
		}
		if maxIdle > 0 {
			fu.MaxIdleConnsPerHost = &maxIdle
		}
		fileUpstreams = append(fileUpstreams, fu)
	}

	var fileRPZ []FileRPZConfig
	for _, r := range cfg.Hooks.Blocking.RPZ {
		path := r.Path
		action := r.Action
		fileRPZ = append(fileRPZ, FileRPZConfig{
			Path:   &path,
			Action: &action,
		})
	}

	var fileBlocklistURLs []FileBlocklistURLConfig
	for _, u := range cfg.Hooks.Blocking.BlocklistURLs {
		url := u.URL
		interval := u.RefreshInterval
		fileBlocklistURLs = append(fileBlocklistURLs, FileBlocklistURLConfig{
			URL:             &url,
			RefreshInterval: &interval,
		})
	}

	var fileRoutes []FileConditionalRouteConfig
	for _, r := range cfg.ConditionalRoutes {
		domain := r.Domain
		upstreamName := r.Upstream
		fileRoutes = append(fileRoutes, FileConditionalRouteConfig{
			Domain:   &domain,
			Upstream: &upstreamName,
		})
	}

	var fileFwdZones []FileForwardingZoneConfig
	for _, fz := range cfg.ForwardingZones {
		domain := fz.Domain
		mode := fz.Mode
		if mode == "" {
			mode = "forward-only"
		}
		upstreams := make([]string, len(fz.Upstreams))
		copy(upstreams, fz.Upstreams)
		fileFwdZones = append(fileFwdZones, FileForwardingZoneConfig{
			Domain:    &domain,
			Upstreams: upstreams,
			Mode:      &mode,
		})
	}

	var fileZones []FileZoneConfig
	for _, z := range cfg.Zones {
		fileRecords := make([]FileZoneRecordConfig, len(z.Records))
		for i, r := range z.Records {
			fileRecords[i] = zoneRecordToFile(r)
		}
		fz := FileZoneConfig{
			Name:    &z.Name,
			Records: fileRecords,
		}
		if z.DNSSEC != nil {
			fd := &FileZoneDNSSECConfig{
				Enabled:   &z.DNSSEC.Enabled,
				Algorithm: &z.DNSSEC.Algorithm,
			}
			if z.DNSSEC.NSEC3 != nil {
				fd.NSEC3 = &FileZoneNSEC3Config{
					Enabled: &z.DNSSEC.NSEC3.Enabled,
				}
				if z.DNSSEC.NSEC3.Iterations != 0 {
					fd.NSEC3.Iterations = &z.DNSSEC.NSEC3.Iterations
				}
				if z.DNSSEC.NSEC3.Salt != "" {
					fd.NSEC3.Salt = &z.DNSSEC.NSEC3.Salt
				}
				if z.DNSSEC.NSEC3.OptOut {
					fd.NSEC3.OptOut = &z.DNSSEC.NSEC3.OptOut
				}
			}
			if z.DNSSEC.KeyFile != "" {
				fd.KeyFile = &z.DNSSEC.KeyFile
			}
			if z.DNSSEC.ZSKFile != "" {
				fd.ZSKFile = &z.DNSSEC.ZSKFile
			}
			fz.DNSSEC = fd
		}
		if z.Rollover != nil {
			fr := &FileZoneRolloverConfig{
				Enabled: &z.Rollover.Enabled,
			}
			if z.Rollover.ZSKDays != 0 {
				fr.ZSKDays = &z.Rollover.ZSKDays
			}
			if z.Rollover.KSKDays != 0 {
				fr.KSKDays = &z.Rollover.KSKDays
			}
			if z.Rollover.Overlap != 0 {
				fr.Overlap = &z.Rollover.Overlap
			}
			if z.Rollover.PrePublish != 0 {
				fr.PrePublish = &z.Rollover.PrePublish
			}
			fz.Rollover = fr
		}
		if len(z.Views) > 0 {
			fileViews := make([]FileZoneViewConfig, len(z.Views))
			for vi, v := range z.Views {
				viewRecords := make([]FileZoneRecordConfig, len(v.Records))
				for ri, r := range v.Records {
					viewRecords[ri] = zoneRecordToFile(r)
				}
				fv := FileZoneViewConfig{
					Name:    &v.Name,
					Records: viewRecords,
				}
				if v.Subnet != "" {
					fv.Subnet = &v.Subnet
				}
				fileViews[vi] = fv
			}
			fz.Views = fileViews
		}
		if len(z.AllowTransfer) > 0 {
			fz.AllowTransfer = append([]string(nil), z.AllowTransfer...)
		}
		fileZones = append(fileZones, fz)
	}

	var fileACLs []FileACLConfig
	for _, a := range cfg.ACLs {
		fa := FileACLConfig{
			Name:   &a.Name,
			Action: &a.Action,
		}
		if a.Subnet != "" {
			fa.Subnet = &a.Subnet
		}
		if a.Zone != "" {
			fa.Zone = &a.Zone
		}
		if a.Protocol != "" {
			fa.Protocol = &a.Protocol
		}
		if a.Upstream != "" {
			fa.Upstream = &a.Upstream
		}
		fileACLs = append(fileACLs, fa)
	}

	return &FileConfig{
		Mode:                &mode,
		NodeName:            &cfg.NodeName,
		NodeID:              &cfg.NodeID,
		DNSPort:             &dnsPort,
		UpstreamAddr:        &upstream,
		Upstreams:           fileUpstreams,
		ConditionalRoutes:   fileRoutes,
		UpstreamConcurrency: &upstreamConcurrency,
		CacheAddr:           &cacheAddr,
		CacheFile:           &cacheFile,
		Ipv4Disable:         &ipv4Disable,
		Ipv6Disable:         &ipv6Disable,
		TcpDisable:          &tcpDisable,
		DoTEnabled:          &dotEnabled,
		DoTPort:             &dotPort,
		DoHEnabled:          &dohEnabled,
		DoHPort:             &dohPort,
		DoQEnabled:          &doqEnabled,
		DoQPort:             &doqPort,
		TLS: &FileTLSConfig{
			CertFile:       &tls.CertFile,
			KeyFile:        &tls.KeyFile,
			CAFile:         &tls.CAFile,
			MinVersion:     &tls.MinVersion,
			AutoSelfSigned: &tls.AutoSelfSigned,
		},
		RateLimit:          &rateLimit,
		StaleAge:           &staleAge,
		NegativeTTL:        &negativeTTL,
		NegativeTTLMin:     &negativeTTLMin,
		RateLimitFailClose: &rateLimitFailClose,
		Tracing: &FileTracingConfig{
			Enable:      &tracingEnable,
			Endpoint:    &tracingEndpoint,
			ServiceName: &tracingServiceName,
			SampleRate:  &tracingSampleRate,
		},
		ReusePort:            &reusePort,
		ReusePortWorkers:     &reusePortWorkers,
		CacheWarmup:          &cacheWarmup,
		CachePersistPath:     &cachePersistPath,
		PrefetchEnable:       &prefetchEnable,
		PrefetchThreshold:    &prefetchThreshold,
		PrefetchWindow:       &prefetchWindow,
		PrefetchInterval:     &prefetchInterval,
		CacheMaxEntries:      &cacheMaxEntries,
		TTLMin:               &ttlMin,
		TTLMax:               &ttlMax,
		UpstreamPoolSize:     &upstreamPoolSize,
		UpstreamPoolIdle:     &upstreamPoolIdle,
		LogLevel:             &logLevel,
		LogMode:              &logMode,
		LogDir:               &logDir,
		LogRetention:         &logRetention,
		TimeZone:             &timeZone,
		MaxTCPConnsPerClient: &maxTCPConnsPerClient,
		DebugEnable:          &debugEnable,
		MetricsEnable:        &metricsEnable,
		MetricsPort:          &metricsPort,
		APIEnable:            &apiEnable,
		APIPort:              &apiPort,
		APIKey:               &apiKey,
		Dns64Prefix:          &dns64Prefix,
		EcsPrefixV4:          &ecsPrefixV4,
		EcsPrefixV6:          &ecsPrefixV6,
		EDNS: &FileEDNSConfig{
			PaddingBlockSize: &ednsPaddingBlockSize,
		},
		Hooks: &FileHookConfig{
			RateLimiting: FileRateLimitHookConfig{
				Enabled:  &hookEnabled,
				Priority: &hookPriority,
				Rate:     &hookRate,
				Action:   &hookAction,
			},
			TokenBucket: &FileTokenBucketHookConfig{
				Enabled:  &tbEnabled,
				Priority: &tbPriority,
				Rate:     &tbRate,
				Burst:    &tbBurst,
				Action:   &tbAction,
				Mode:     &tbMode,
			},
			ResponseRateLimiting: &FileResponseRateLimitHookConfig{
				Enabled:  &rrlEnabled,
				Priority: &rrlPriority,
				Rate:     &rrlRate,
				Slip:     &rrlSlip,
				Action:   &rrlAction,
			},
			Blocking: &FileBlockingHookConfig{
				Enabled:         &blockingEnabled,
				Priority:        &blockingPriority,
				BlockAction:     &blockingAction,
				SinkholeAddr:    &blockingSinkhole,
				Blocklists:      blockingLists,
				Allowlists:      blockingAllowlists,
				BlocklistURLs:   fileBlocklistURLs,
				DomainRPS:       &blockingDomainRPS,
				RPZ:             fileRPZ,
				StatsEnabled:    &blockingStatsEnabled,
				StatsMaxDomains: &blockingStatsMaxDomains,
				StatsMaxClients: &blockingStatsMaxClients,
				StatsRetention:  &blockingStatsRetention,
			},
			QMinimizer: &FileQMinimizerHookConfig{
				Enabled:    &qminEnabled,
				Priority:   &qminPriority,
				KeepLabels: &qminKeepLabels,
			},
			AnyQuery: &FileAnyQueryHookConfig{
				Enabled:  &anyQueryEnabled,
				Priority: &anyQueryPriority,
				Action:   &anyQueryAction,
			},
			Dns64: &FileDns64HookConfig{
				Enabled:  &dns64HookEnabled,
				Priority: &dns64HookPriority,
				Prefix:   &dns64HookPrefix,
			},
			ECS: &FileEcsHookConfig{
				Enabled:  &ecsHookEnabled,
				Priority: &ecsHookPriority,
				PrefixV4: &ecsHookPrefixV4,
				PrefixV6: &ecsHookPrefixV6,
			},
			Dnssec: &FileDnssecHookConfig{
				Enabled:     &dnssecEnabled,
				Priority:    &dnssecPriority,
				Validation:  &dnssecValidation,
				TrustAnchor: &dnssecTrustAnchor,
			},
			QueryLog: &FileQueryLogHookConfig{
				Enabled:       &queryLogEnabled,
				Priority:      &queryLogPriority,
				File:          &queryLogFile,
				RetentionDays: &queryLogRetention,
			},
			SpecialDomain: &FileSpecialDomainHookConfig{
				Enabled:  &specialDomainEnabled,
				Priority: &specialDomainPriority,
			},
		},
		ForwardingZones: fileFwdZones,
		DHCP: &FileDHCPConfig{
			Enabled:      &dhcpEnabled,
			LeaseFile:    &dhcpLeaseFile,
			Format:       &dhcpFormat,
			Domain:       &dhcpDomain,
			TTL:          &dhcpTTL,
			PollInterval: &dhcpPollInterval,
		},
		Zones: fileZones,
		ACLs:  fileACLs,
	}
}

func zoneRecordToFile(zc ZoneRecordConfig) FileZoneRecordConfig {
	fr := FileZoneRecordConfig{
		Name: zc.Name,
		Type: zc.Type,
	}
	if zc.TTL != 0 {
		fr.TTL = &zc.TTL
	}
	fr.IP = zc.IP
	fr.Target = zc.Target
	fr.Preference = zc.Preference
	fr.Host = zc.Host
	fr.MName = zc.MName
	fr.RName = zc.RName
	fr.Serial = zc.Serial
	fr.Refresh = zc.Refresh
	fr.Retry = zc.Retry
	fr.Expire = zc.Expire
	fr.Minimum = zc.Minimum
	fr.SRVPriority = zc.SRVPriority
	fr.SRVWeight = zc.SRVWeight
	fr.SRVPort = zc.SRVPort
	fr.SRVTarget = zc.SRVTarget
	fr.TXTData = zc.TXTData
	fr.DNSKEYFlags = zc.DNSKEYFlags
	fr.DNSKEYAlgorithm = zc.DNSKEYAlgorithm
	fr.DNSKEYPublicKey = zc.DNSKEYPublicKey
	fr.RRSIGTypeCovered = zc.RRSIGTypeCovered
	fr.RRSIGAlgorithm = zc.RRSIGAlgorithm
	fr.RRSIGLabels = zc.RRSIGLabels
	fr.RRSIGOriginalTTL = zc.RRSIGOriginalTTL
	fr.RRSIGExpiration = zc.RRSIGExpiration
	fr.RRSIGInception = zc.RRSIGInception
	fr.RRSIGKeyTag = zc.RRSIGKeyTag
	fr.RRSIGSignerName = zc.RRSIGSignerName
	fr.RRSIGSignature = zc.RRSIGSignature
	fr.NSECNextDomain = zc.NSECNextDomain
	fr.NSECTypes = zc.NSECTypes
	return fr
}

func writeFile(path string, fc *FileConfig) error {
	data, err := yaml.Marshal(fc)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	header := `# northstar configuration
#
# Environment variables override every value in this file.
# Hierarchy (highest to lowest):
#   1. NORTHSTAR_* environment variables
#   2. Values in this file
#   3. Built-in defaults
#
# To use this file: place it at ./northstar.yaml or set
# the NORTHSTAR_CONFIG env var to a custom path.
# If no config file exists, this file is auto-generated on startup.
# You only need to uncomment and change the values you want to override.

`
	return os.WriteFile(path, append([]byte(header), data...), 0644)
}

func WriteEffectiveConfig(path string, cfg *Config) error {
	return writeFile(path, configToFile(cfg))
}

func applyFileZones(cfg *Config, fc *FileConfig) {
	if fc.Zones == nil {
		return
	}
	cfg.Zones = make([]ZoneConfig, len(fc.Zones))
	for i, fz := range fc.Zones {
		cfg.Zones[i] = ZoneConfig{}
		if fz.Name != nil {
			cfg.Zones[i].Name = *fz.Name
		}
		if len(fz.AllowTransfer) > 0 {
			cfg.Zones[i].AllowTransfer = append([]string(nil), fz.AllowTransfer...)
		}
		if fz.Records != nil {
			cfg.Zones[i].Records = make([]ZoneRecordConfig, len(fz.Records))
			for j, fr := range fz.Records {
				cfg.Zones[i].Records[j] = fileZoneRecordToConfig(fr)
			}
		}
		if fz.DNSSEC != nil {
			d := &ZoneDNSSECConfig{}
			if fz.DNSSEC.Enabled != nil {
				d.Enabled = *fz.DNSSEC.Enabled
			}
			if fz.DNSSEC.Algorithm != nil {
				d.Algorithm = *fz.DNSSEC.Algorithm
			}
			if fz.DNSSEC.KeyFile != nil {
				d.KeyFile = *fz.DNSSEC.KeyFile
			}
			if fz.DNSSEC.ZSKFile != nil {
				d.ZSKFile = *fz.DNSSEC.ZSKFile
			}
			if fz.DNSSEC.NSEC3 != nil {
				n3 := &ZoneNSEC3Config{}
				if fz.DNSSEC.NSEC3.Enabled != nil {
					n3.Enabled = *fz.DNSSEC.NSEC3.Enabled
				}
				if fz.DNSSEC.NSEC3.Iterations != nil {
					n3.Iterations = *fz.DNSSEC.NSEC3.Iterations
				}
				if fz.DNSSEC.NSEC3.Salt != nil {
					n3.Salt = *fz.DNSSEC.NSEC3.Salt
				}
				if fz.DNSSEC.NSEC3.OptOut != nil {
					n3.OptOut = *fz.DNSSEC.NSEC3.OptOut
				}
				d.NSEC3 = n3
			}
			cfg.Zones[i].DNSSEC = d
		}
		if fz.Rollover != nil {
			r := &ZoneRolloverConfig{}
			if fz.Rollover.Enabled != nil {
				r.Enabled = *fz.Rollover.Enabled
			}
			if fz.Rollover.ZSKDays != nil {
				r.ZSKDays = *fz.Rollover.ZSKDays
			}
			if fz.Rollover.KSKDays != nil {
				r.KSKDays = *fz.Rollover.KSKDays
			}
			if fz.Rollover.Overlap != nil {
				r.Overlap = *fz.Rollover.Overlap
			}
			if fz.Rollover.PrePublish != nil {
				r.PrePublish = *fz.Rollover.PrePublish
			}
			cfg.Zones[i].Rollover = r
		}
		if len(fz.Views) > 0 {
			cfg.Zones[i].Views = make([]ZoneViewConfig, len(fz.Views))
			for vi, fv := range fz.Views {
				zv := ZoneViewConfig{}
				if fv.Name != nil {
					zv.Name = *fv.Name
				}
				if fv.Subnet != nil {
					zv.Subnet = *fv.Subnet
				}
				if len(fv.Records) > 0 {
					zv.Records = make([]ZoneRecordConfig, len(fv.Records))
					for j, fr := range fv.Records {
						zv.Records[j] = fileZoneRecordToConfig(fr)
					}
				}
				cfg.Zones[i].Views[vi] = zv
			}
		}
	}
}

func applyFileACLs(cfg *Config, fc *FileConfig) {
	if fc.ACLs == nil {
		return
	}
	cfg.ACLs = make([]ACLConfig, len(fc.ACLs))
	for i, fa := range fc.ACLs {
		cfg.ACLs[i] = fileACLToConfig(fa)
	}
}

func WriteDefaultConfig(path string) error {
	mode := "prod"
	dnsPort := 53
	upstream := "8.8.8.8:53"
	cacheAddr := ""
	cacheFile := ""
	ipv4Disable := false
	ipv6Disable := false
	tcpDisable := false
	certFile := ""
	keyFile := ""
	caFile := ""
	tlsMinVer := "1.2"
	autoSelfSigned := true
	rateLimit := 0
	staleAge := 60
	negativeTTL := 0
	negativeTTLMin := 0
	cacheWarmup := false
	cachePersistPath := ""
	prefetchEnable := false
	prefetchThreshold := 5
	prefetchWindow := 30
	prefetchInterval := 30
	cacheMaxEntries := 0
	ttlMin := 0
	ttlMax := 0
	upstreamPoolSize := 10
	upstreamPoolIdle := 30
	upstreamConcurrency := 1
	logLevel := ""
	logMode := ""
	logDir := "."
	logRetention := 7
	timeZone := ""
	maxTCPConnsPerClient := 0
	debugEnable := false
	rateLimitFailClose := false
	tracingEnable := false
	tracingEndpoint := "localhost:4317"
	tracingServiceName := "northstar"
	tracingSampleRate := 0.1
	reusePort := true
	reusePortWorkers := 0
	metricsEnable := false
	metricsPort := 9153
	apiEnable := false
	apiPort := 9163
	apiKey := ""
	dotEnabled := true
	dotPort := 853
	dohEnabled := true
	dohPort := 443
	doqEnabled := true
	doqPort := 853
	dns64Prefix := "64:ff9b::/96"
	ecsPrefixV4 := 24
	ecsPrefixV6 := 56
	hookEnabled := false
	hookPriority := 100
	hookRate := 0
	hookAction := "servfail"
	tbEnabled := false
	tbPriority := 100
	tbRate := 0
	tbBurst := 0
	tbAction := "servfail"
	tbMode := "memory"
	rrlEnabled := false
	rrlPriority := 800
	rrlRate := 0
	rrlSlip := 2
	rrlAction := "drop"
	blockingEnabled := false
	blockingPriority := 200
	blockingAction := "nxdomain"
	blockingSinkhole := "127.0.0.1"
	blockingDomainRPS := 0
	blockingStatsEnabled := true
	blockingStatsMaxDomains := 1000
	blockingStatsMaxClients := 1000
	blockingStatsRetention := 30
	qminEnabled := false
	qminPriority := 300
	qminKeepLabels := 2
	anyQueryEnabled := false
	anyQueryPriority := 400
	anyQueryAction := "minimal"
	dns64HookEnabled := false
	dns64HookPriority := 500
	dns64HookPrefix := "64:ff9b::/96"
	ecsHookEnabled := false
	ecsHookPriority := 600
	ecsHookPrefixV4 := 24
	ecsHookPrefixV6 := 56
	dnssecEnabled := false
	dnssecPriority := 700
	dnssecValidation := "opportunistic"
	dnssecTrustAnchor := ""
	queryLogEnabled := false
	queryLogPriority := 900
	queryLogFile := "./query.log"
	queryLogRetention := 7
	specialDomainEnabled := true
	specialDomainPriority := 60

	name := "default"
	addr := "8.8.8.8:53"
	defPriority := 0
	timeout := 5
	tcpOnly := false
	healthCheck := true
	healthInterval := 30
	healthTimeout := 5
	maxFails := 3
	weight := 1
	adaptiveFactor := 0.0

	nodeName := ""
	nodeID := ""

	fc := FileConfig{
		Mode:         &mode,
		NodeName:     &nodeName,
		NodeID:       &nodeID,
		DNSPort:      &dnsPort,
		UpstreamAddr: &upstream,
		Upstreams: []FileUpstreamConfig{{
			Name:                  &name,
			Address:               &addr,
			Priority:              &defPriority,
			Timeout:               &timeout,
			TCPOnly:               &tcpOnly,
			HealthCheck:           &healthCheck,
			HealthInterval:        &healthInterval,
			HealthTimeout:         &healthTimeout,
			MaxFails:              &maxFails,
			Weight:                &weight,
			AdaptiveTimeoutFactor: &adaptiveFactor,
		}},
		UpstreamConcurrency: &upstreamConcurrency,
		CacheAddr:           &cacheAddr,
		CacheFile:           &cacheFile,
		Ipv4Disable:         &ipv4Disable,
		Ipv6Disable:         &ipv6Disable,
		TcpDisable:          &tcpDisable,
		DoTEnabled:          &dotEnabled,
		DoTPort:             &dotPort,
		DoHEnabled:          &dohEnabled,
		DoHPort:             &dohPort,
		DoQEnabled:          &doqEnabled,
		DoQPort:             &doqPort,
		Dns64Prefix:         &dns64Prefix,
		EcsPrefixV4:         &ecsPrefixV4,
		EcsPrefixV6:         &ecsPrefixV6,
		TLS: &FileTLSConfig{
			CertFile:       &certFile,
			KeyFile:        &keyFile,
			CAFile:         &caFile,
			MinVersion:     &tlsMinVer,
			AutoSelfSigned: &autoSelfSigned,
		},
		RateLimit:          &rateLimit,
		StaleAge:           &staleAge,
		NegativeTTL:        &negativeTTL,
		NegativeTTLMin:     &negativeTTLMin,
		RateLimitFailClose: &rateLimitFailClose,
		Tracing: &FileTracingConfig{
			Enable:      &tracingEnable,
			Endpoint:    &tracingEndpoint,
			ServiceName: &tracingServiceName,
			SampleRate:  &tracingSampleRate,
		},
		ReusePort:            &reusePort,
		ReusePortWorkers:     &reusePortWorkers,
		CacheWarmup:          &cacheWarmup,
		CachePersistPath:     &cachePersistPath,
		PrefetchEnable:       &prefetchEnable,
		PrefetchThreshold:    &prefetchThreshold,
		PrefetchWindow:       &prefetchWindow,
		PrefetchInterval:     &prefetchInterval,
		CacheMaxEntries:      &cacheMaxEntries,
		TTLMin:               &ttlMin,
		TTLMax:               &ttlMax,
		UpstreamPoolSize:     &upstreamPoolSize,
		UpstreamPoolIdle:     &upstreamPoolIdle,
		LogLevel:             &logLevel,
		LogMode:              &logMode,
		LogDir:               &logDir,
		LogRetention:         &logRetention,
		TimeZone:             &timeZone,
		MaxTCPConnsPerClient: &maxTCPConnsPerClient,
		DebugEnable:          &debugEnable,
		MetricsEnable:        &metricsEnable,
		MetricsPort:          &metricsPort,
		APIEnable:            &apiEnable,
		APIPort:              &apiPort,
		APIKey:               &apiKey,
		Hooks: &FileHookConfig{
			RateLimiting: FileRateLimitHookConfig{
				Enabled:  &hookEnabled,
				Priority: &hookPriority,
				Rate:     &hookRate,
				Action:   &hookAction,
			},
			TokenBucket: &FileTokenBucketHookConfig{
				Enabled:  &tbEnabled,
				Priority: &tbPriority,
				Rate:     &tbRate,
				Burst:    &tbBurst,
				Action:   &tbAction,
				Mode:     &tbMode,
			},
			ResponseRateLimiting: &FileResponseRateLimitHookConfig{
				Enabled:  &rrlEnabled,
				Priority: &rrlPriority,
				Rate:     &rrlRate,
				Slip:     &rrlSlip,
				Action:   &rrlAction,
			},
			Blocking: &FileBlockingHookConfig{
				Enabled:         &blockingEnabled,
				Priority:        &blockingPriority,
				BlockAction:     &blockingAction,
				SinkholeAddr:    &blockingSinkhole,
				DomainRPS:       &blockingDomainRPS,
				StatsEnabled:    &blockingStatsEnabled,
				StatsMaxDomains: &blockingStatsMaxDomains,
				StatsMaxClients: &blockingStatsMaxClients,
				StatsRetention:  &blockingStatsRetention,
			},
			QMinimizer: &FileQMinimizerHookConfig{
				Enabled:    &qminEnabled,
				Priority:   &qminPriority,
				KeepLabels: &qminKeepLabels,
			},
			AnyQuery: &FileAnyQueryHookConfig{
				Enabled:  &anyQueryEnabled,
				Priority: &anyQueryPriority,
				Action:   &anyQueryAction,
			},
			Dns64: &FileDns64HookConfig{
				Enabled:  &dns64HookEnabled,
				Priority: &dns64HookPriority,
				Prefix:   &dns64HookPrefix,
			},
			ECS: &FileEcsHookConfig{
				Enabled:  &ecsHookEnabled,
				Priority: &ecsHookPriority,
				PrefixV4: &ecsHookPrefixV4,
				PrefixV6: &ecsHookPrefixV6,
			},
			Dnssec: &FileDnssecHookConfig{
				Enabled:     &dnssecEnabled,
				Priority:    &dnssecPriority,
				Validation:  &dnssecValidation,
				TrustAnchor: &dnssecTrustAnchor,
			},
			QueryLog: &FileQueryLogHookConfig{
				Enabled:       &queryLogEnabled,
				Priority:      &queryLogPriority,
				File:          &queryLogFile,
				RetentionDays: &queryLogRetention,
			},
			SpecialDomain: &FileSpecialDomainHookConfig{
				Enabled:  &specialDomainEnabled,
				Priority: &specialDomainPriority,
			},
		},
	}

	return writeFile(path, &fc)
}
