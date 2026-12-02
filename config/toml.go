package config

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/BurntSushi/toml"
)

type FileUpstreamConfigTOML struct {
	Name                  *string  `toml:"name"`
	Address               *string  `toml:"address"`
	Priority              *int     `toml:"priority"`
	Timeout               *int     `toml:"timeout"`
	TCPOnly               *bool    `toml:"tcp_only"`
	TLS                   *bool    `toml:"tls"`
	TLSServerName         *string  `toml:"tls_server_name"`
	DoHURL                *string  `toml:"doh_url"`
	DoQ                   *bool    `toml:"doq"`
	HTTPProxyAddress      *string  `toml:"http_proxy_address,omitempty"`
	HTTPProxyAuth         *string  `toml:"http_proxy_auth,omitempty"`
	HTTP2Enabled          *bool    `toml:"http2_enabled,omitempty"`
	MaxIdleConnsPerHost   *int     `toml:"max_idle_conns_per_host,omitempty"`
	HealthCheck           *bool    `toml:"health_check"`
	HealthInterval        *int     `toml:"health_interval"`
	HealthTimeout         *int     `toml:"health_timeout"`
	MaxFails              *int     `toml:"max_fails"`
	AdaptiveTimeoutFactor *float64 `toml:"adaptive_timeout_factor"`
}

type FileConditionalRouteConfigTOML struct {
	Domain   *string `toml:"domain"`
	Upstream *string `toml:"upstream"`
}

type FileForwardingZoneConfigTOML struct {
	Domain    *string  `toml:"domain"`
	Upstreams []string `toml:"upstreams"`
	Mode      *string  `toml:"mode,omitempty"`
}

type FileTLSConfigTOML struct {
	CertFile       *string `toml:"cert_file"`
	KeyFile        *string `toml:"key_file"`
	CAFile         *string `toml:"ca_file"`
	MinVersion     *string `toml:"min_version"`
	AutoSelfSigned *bool   `toml:"auto_self_signed"`
}

type FileRateLimitHookConfigTOML struct {
	Enabled  *bool   `toml:"enabled"`
	Priority *int    `toml:"priority"`
	Rate     *int    `toml:"rate"`
	Action   *string `toml:"action"`
}

type FileTokenBucketHookConfigTOML struct {
	Enabled  *bool   `toml:"enabled"`
	Priority *int    `toml:"priority"`
	Rate     *int    `toml:"rate"`
	Burst    *int    `toml:"burst"`
	Action   *string `toml:"action"`
	Mode     *string `toml:"mode"`
}

type FileResponseRateLimitHookConfigTOML struct {
	Enabled  *bool   `toml:"enabled"`
	Priority *int    `toml:"priority"`
	Rate     *int    `toml:"rate"`
	Slip     *int    `toml:"slip"`
	Action   *string `toml:"action"`
}

type FileRPZConfigTOML struct {
	Path   *string `toml:"path"`
	Action *string `toml:"action"`
}

type FileBlocklistURLConfigTOML struct {
	URL             *string `toml:"url"`
	RefreshInterval *int    `toml:"refresh_interval"`
}

type FileBlockingHookConfigTOML struct {
	Enabled         *bool                        `toml:"enabled"`
	Priority        *int                         `toml:"priority"`
	BlockAction     *string                      `toml:"block_action"`
	SinkholeAddr    *string                      `toml:"sinkhole_addr"`
	Blocklists      []string                     `toml:"blocklists"`
	Allowlists      []string                     `toml:"allowlists"`
	BlocklistURLs   []FileBlocklistURLConfigTOML `toml:"blocklist_urls"`
	DomainRPS       *int                         `toml:"domain_rps"`
	RPZ             []FileRPZConfigTOML          `toml:"rpz"`
	StatsEnabled    *bool                        `toml:"stats_enabled"`
	StatsMaxDomains *int                         `toml:"stats_max_domains"`
	StatsMaxClients *int                         `toml:"stats_max_clients"`
	StatsRetention  *int                         `toml:"stats_retention"`
}

type FileQMinimizerHookConfigTOML struct {
	Enabled    *bool `toml:"enabled"`
	Priority   *int  `toml:"priority"`
	KeepLabels *int  `toml:"keep_labels"`
}

type FileAnyQueryHookConfigTOML struct {
	Enabled  *bool   `toml:"enabled"`
	Priority *int    `toml:"priority"`
	Action   *string `toml:"action"`
}

type FileDns64HookConfigTOML struct {
	Enabled  *bool   `toml:"enabled"`
	Priority *int    `toml:"priority"`
	Prefix   *string `toml:"prefix"`
}

type FileEcsHookConfigTOML struct {
	Enabled  *bool `toml:"enabled"`
	Priority *int  `toml:"priority"`
	PrefixV4 *int  `toml:"prefix_v4"`
	PrefixV6 *int  `toml:"prefix_v6"`
}

type FileDnssecHookConfigTOML struct {
	Enabled     *bool   `toml:"enabled"`
	Priority    *int    `toml:"priority"`
	Validation  *string `toml:"validation"`
	TrustAnchor *string `toml:"trust_anchor"`
}

type FileQueryLogHookConfigTOML struct {
	Enabled       *bool   `toml:"enabled"`
	Priority      *int    `toml:"priority"`
	File          *string `toml:"file"`
	RetentionDays *int    `toml:"retention_days"`
}

type FileSpecialDomainHookConfigTOML struct {
	Enabled  *bool `toml:"enabled"`
	Priority *int  `toml:"priority"`
}

type FileHookConfigTOML struct {
	RateLimiting         FileRateLimitHookConfigTOML          `toml:"rate_limiting"`
	TokenBucket          *FileTokenBucketHookConfigTOML       `toml:"token_bucket"`
	ResponseRateLimiting *FileResponseRateLimitHookConfigTOML `toml:"response_rate_limiting"`
	Blocking             *FileBlockingHookConfigTOML          `toml:"blocking"`
	QMinimizer           *FileQMinimizerHookConfigTOML        `toml:"qminimizer"`
	AnyQuery             *FileAnyQueryHookConfigTOML          `toml:"any_query"`
	Dns64                *FileDns64HookConfigTOML             `toml:"dns64"`
	ECS                  *FileEcsHookConfigTOML               `toml:"ecs"`
	Dnssec               *FileDnssecHookConfigTOML            `toml:"dnssec"`
	QueryLog             *FileQueryLogHookConfigTOML          `toml:"query_log"`
	SpecialDomain        *FileSpecialDomainHookConfigTOML     `toml:"special_domain"`
}

type FileTracingConfigTOML struct {
	Enable      *bool    `toml:"enable"`
	Endpoint    *string  `toml:"endpoint"`
	ServiceName *string  `toml:"service_name"`
	SampleRate  *float64 `toml:"sample_rate"`
}

type FileDHCPConfigTOML struct {
	Enabled      *bool   `toml:"enabled"`
	LeaseFile    *string `toml:"lease_file"`
	Format       *string `toml:"format,omitempty"`
	Domain       *string `toml:"domain,omitempty"`
	TTL          *int    `toml:"ttl,omitempty"`
	PollInterval *int    `toml:"poll_interval,omitempty"`
}

type FileEDNSConfigTOML struct {
	PaddingBlockSize *int `toml:"padding_block_size"`
}

type FileZoneRecordConfigTOML struct {
	Name string  `toml:"name"`
	Type string  `toml:"type"`
	TTL  *uint32 `toml:"ttl,omitempty"`

	IP         *string `toml:"ip,omitempty"`
	Target     *string `toml:"target,omitempty"`
	Preference *uint16 `toml:"preference,omitempty"`
	Host       *string `toml:"host,omitempty"`

	MName   *string `toml:"mname,omitempty"`
	RName   *string `toml:"rname,omitempty"`
	Serial  *uint32 `toml:"serial,omitempty"`
	Refresh *uint32 `toml:"refresh,omitempty"`
	Retry   *uint32 `toml:"retry,omitempty"`
	Expire  *uint32 `toml:"expire,omitempty"`
	Minimum *uint32 `toml:"minimum,omitempty"`

	SRVPriority *uint16 `toml:"srv_priority,omitempty"`
	SRVWeight   *uint16 `toml:"srv_weight,omitempty"`
	SRVPort     *uint16 `toml:"srv_port,omitempty"`
	SRVTarget   *string `toml:"srv_target,omitempty"`

	TXTData *string `toml:"txt_data,omitempty"`

	DNSKEYFlags     *uint16 `toml:"dnskey_flags,omitempty"`
	DNSKEYAlgorithm *uint8  `toml:"dnskey_algorithm,omitempty"`
	DNSKEYPublicKey *string `toml:"dnskey_public_key,omitempty"`

	RRSIGTypeCovered *uint16 `toml:"rrsig_type_covered,omitempty"`
	RRSIGAlgorithm   *uint8  `toml:"rrsig_algorithm,omitempty"`
	RRSIGLabels      *uint8  `toml:"rrsig_labels,omitempty"`
	RRSIGOriginalTTL *uint32 `toml:"rrsig_original_ttl,omitempty"`
	RRSIGExpiration  *uint32 `toml:"rrsig_expiration,omitempty"`
	RRSIGInception   *uint32 `toml:"rrsig_inception,omitempty"`
	RRSIGKeyTag      *uint16 `toml:"rrsig_key_tag,omitempty"`
	RRSIGSignerName  *string `toml:"rrsig_signer_name,omitempty"`
	RRSIGSignature   *string `toml:"rrsig_signature,omitempty"`

	NSECNextDomain *string   `toml:"nsec_next_domain,omitempty"`
	NSECTypes      *[]uint16 `toml:"nsec_types,omitempty"`
}

type FileZoneNSEC3ConfigTOML struct {
	Enabled    *bool   `toml:"enabled"`
	Iterations *uint16 `toml:"iterations,omitempty"`
	Salt       *string `toml:"salt,omitempty"`
	OptOut     *bool   `toml:"opt_out,omitempty"`
}

type FileZoneDNSSECConfigTOML struct {
	Enabled   *bool                    `toml:"enabled"`
	Algorithm *string                  `toml:"algorithm"`
	KeyFile   *string                  `toml:"key_file,omitempty"`
	ZSKFile   *string                  `toml:"zsk_file,omitempty"`
	NSEC3     *FileZoneNSEC3ConfigTOML `toml:"nsec3,omitempty"`
}

type FileZoneViewConfigTOML struct {
	Name    *string                    `toml:"name"`
	Subnet  *string                    `toml:"subnet"`
	Records []FileZoneRecordConfigTOML `toml:"records,omitempty"`
}

type FileZoneRolloverConfigTOML struct {
	Enabled    *bool `toml:"enabled"`
	ZSKDays    *int  `toml:"zsk_days,omitempty"`
	KSKDays    *int  `toml:"ksk_days,omitempty"`
	Overlap    *int  `toml:"overlap_days,omitempty"`
	PrePublish *int  `toml:"pre_publish_days,omitempty"`
}

type FileZoneConfigTOML struct {
	Name          *string                     `toml:"name"`
	Records       []FileZoneRecordConfigTOML  `toml:"records,omitempty"`
	DNSSEC        *FileZoneDNSSECConfigTOML   `toml:"dnssec,omitempty"`
	Rollover      *FileZoneRolloverConfigTOML `toml:"rollover,omitempty"`
	Views         []FileZoneViewConfigTOML    `toml:"views,omitempty"`
	AllowTransfer []string                    `toml:"allow_transfer,omitempty"`
}

type FileACLConfigTOML struct {
	Name     *string `toml:"name"`
	Action   *string `toml:"action"`
	Subnet   *string `toml:"subnet,omitempty"`
	Zone     *string `toml:"zone,omitempty"`
	Protocol *string `toml:"protocol,omitempty"`
	Upstream *string `toml:"upstream,omitempty"`
}

type FileConfigTOML struct {
	Mode                 *string                          `toml:"mode"`
	NodeName             *string                          `toml:"node_name"`
	DNSPort              *int                             `toml:"dns_port"`
	UpstreamAddr         *string                          `toml:"upstream"`
	Upstreams            []FileUpstreamConfigTOML         `toml:"upstreams"`
	ConditionalRoutes    []FileConditionalRouteConfigTOML `toml:"conditional_routes"`
	ForwardingZones      []FileForwardingZoneConfigTOML   `toml:"forwarding_zones,omitempty"`
	UpstreamConcurrency  *int                             `toml:"upstream_concurrency"`
	CacheAddr            *string                          `toml:"cache_addr"`
	CacheFile            *string                          `toml:"cache_file"`
	Ipv4Disable          *bool                            `toml:"ipv4_disable"`
	Ipv6Disable          *bool                            `toml:"ipv6_disable"`
	TcpDisable           *bool                            `toml:"tcp_disable"`
	RateLimit            *int                             `toml:"rate_limit"`
	StaleAge             *int                             `toml:"stale_age"`
	NegativeTTL          *int                             `toml:"negative_ttl"`
	NegativeTTLMin       *int                             `toml:"negative_ttl_min"`
	CachePersistPath     *string                          `toml:"cache_persist_path"`
	PrefetchEnable       *bool                            `toml:"prefetch_enable"`
	PrefetchThreshold    *int                             `toml:"prefetch_threshold"`
	PrefetchWindow       *int                             `toml:"prefetch_window"`
	PrefetchInterval     *int                             `toml:"prefetch_interval"`
	CacheMaxEntries      *int                             `toml:"cache_max_entries"`
	TTLMin               *int                             `toml:"ttl_min"`
	TTLMax               *int                             `toml:"ttl_max"`
	UpstreamPoolSize     *int                             `toml:"upstream_pool_size"`
	UpstreamPoolIdle     *int                             `toml:"upstream_pool_idle"`
	LogLevel             *string                          `toml:"log_level"`
	LogMode              *string                          `toml:"log_mode"`
	LogDir               *string                          `toml:"log_dir"`
	LogRetention         *int                             `toml:"log_retention"`
	TimeZone             *string                          `toml:"timezone"`
	MaxTCPConnsPerClient *int                             `toml:"max_tcp_conns_per_client"`
	DebugEnable          *bool                            `toml:"debug_enable"`
	MetricsEnable        *bool                            `toml:"metrics_enable"`
	MetricsPort          *int                             `toml:"metrics_port"`
	APIEnable            *bool                            `toml:"api_enable"`
	APIPort              *int                             `toml:"api_port"`
	APIKey               *string                          `toml:"api_key"`
	APITLSEnable         *bool                            `toml:"api_tls_enable"`
	DoTEnabled           *bool                            `toml:"dot_enabled"`
	DoTPort              *int                             `toml:"dot_port"`
	DoHEnabled           *bool                            `toml:"doh_enabled"`
	DoHPort              *int                             `toml:"doh_port"`
	DoQEnabled           *bool                            `toml:"doq_enabled"`
	DoQPort              *int                             `toml:"doq_port"`
	Dns64Prefix          *string                          `toml:"dns64_prefix"`
	EcsPrefixV4          *int                             `toml:"ecs_prefix_v4"`
	EcsPrefixV6          *int                             `toml:"ecs_prefix_v6"`
	TLS                  *FileTLSConfigTOML               `toml:"tls"`
	Zones                []FileZoneConfigTOML             `toml:"zones,omitempty"`
	ReusePort            *bool                            `toml:"reuse_port"`
	ReusePortWorkers     *int                             `toml:"reuse_port_workers"`
	RateLimitFailClose   *bool                            `toml:"rate_limit_fail_close"`
	ACLs                 []FileACLConfigTOML              `toml:"acls,omitempty"`
	DHCP                 *FileDHCPConfigTOML              `toml:"dhcp,omitempty"`
	Tracing              *FileTracingConfigTOML           `toml:"tracing"`
	Hooks                *FileHookConfigTOML              `toml:"hooks"`
	EDNS                 *FileEDNSConfigTOML              `toml:"edns,omitempty"`
}

// The TOML structs are the canonical on-disk representation. File* names are
// kept as aliases so the apply/convert code is independent of the format.
type FileRPZConfig = FileRPZConfigTOML
type FileBlocklistURLConfig = FileBlocklistURLConfigTOML
type FileBlockingHookConfig = FileBlockingHookConfigTOML
type FileTLSConfig = FileTLSConfigTOML
type FileQMinimizerHookConfig = FileQMinimizerHookConfigTOML
type FileAnyQueryHookConfig = FileAnyQueryHookConfigTOML
type FileDns64HookConfig = FileDns64HookConfigTOML
type FileEcsHookConfig = FileEcsHookConfigTOML
type FileDnssecHookConfig = FileDnssecHookConfigTOML
type FileQueryLogHookConfig = FileQueryLogHookConfigTOML
type FileSpecialDomainHookConfig = FileSpecialDomainHookConfigTOML
type FileTracingConfig = FileTracingConfigTOML
type FileHookConfig = FileHookConfigTOML
type FileRateLimitHookConfig = FileRateLimitHookConfigTOML
type FileResponseRateLimitHookConfig = FileResponseRateLimitHookConfigTOML
type FileTokenBucketHookConfig = FileTokenBucketHookConfigTOML
type FileUpstreamConfig = FileUpstreamConfigTOML
type FileConditionalRouteConfig = FileConditionalRouteConfigTOML
type FileForwardingZoneConfig = FileForwardingZoneConfigTOML
type FileZoneRecordConfig = FileZoneRecordConfigTOML
type FileZoneNSEC3Config = FileZoneNSEC3ConfigTOML
type FileZoneDNSSECConfig = FileZoneDNSSECConfigTOML
type FileZoneViewConfig = FileZoneViewConfigTOML
type FileZoneRolloverConfig = FileZoneRolloverConfigTOML
type FileZoneConfig = FileZoneConfigTOML
type FileACLConfig = FileACLConfigTOML
type FileDHCPConfig = FileDHCPConfigTOML
type FileEDNSConfig = FileEDNSConfigTOML
type FileConfig = FileConfigTOML

func loadFileTOML(path string) (*FileConfigTOML, error) {
	var fc FileConfigTOML
	if _, err := toml.DecodeFile(path, &fc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &fc, nil
}

func loadFileTOMLBytes(data []byte) (*FileConfigTOML, error) {
	var fc FileConfigTOML
	if err := toml.Unmarshal(data, &fc); err != nil {
		return nil, fmt.Errorf("parse toml: %w", err)
	}
	return &fc, nil
}

func writeFileTOML(path string, fc *FileConfigTOML) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			slog.Error("failed to close TOML config file", "path", path, "error", err)
		}
	}()

	header := `# northstar configuration
#
# Environment variables override every value in this file.
# Hierarchy (highest to lowest):
#   1. NORTHSTAR_* environment variables
#   2. Values in this file
#   3. Built-in defaults
#
# To use this file: place it at ./northstar.toml or set
# the NORTHSTAR_CONFIG env var to a custom path.
# If no config file exists, this file is auto-generated on startup.
# You only need to uncomment and change the values you want to override.

`
	if _, err := f.WriteString(header); err != nil {
		return fmt.Errorf("write header: %w", err)
	}

	enc := toml.NewEncoder(f)
	enc.Indent = ""
	if err := enc.Encode(fc); err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	return nil
}

func WriteDefaultConfigTOML(path string) error {
	cfg := defaultConfig()
	migrateUpstreams(&cfg)
	return writeFileTOML(path, configToFile(&cfg))
}
