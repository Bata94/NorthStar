package zone

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"log/slog"
	"sync"
	"time"

	"github.com/bata94/northstar/config"
	"github.com/bata94/northstar/dns"
)

type RolloverPhase int

const (
	RolloverIdle       RolloverPhase = iota
	RolloverPublishing               // new DNSKEY published, still signing with old key
	RolloverActive                   // signing with new key, old DNSKEY still present
	RolloverCleanup                  // old DNSKEY removed
)

// ZoneRollover rotates the ZSK and KSK of an authoritative zone. The ZSK and
// KSK state machines advance independently on a daily tick; the ZSK keeps
// signatures fresh, while the KSK rollover publishes a second KSK and waits
// for the DS record in the parent to propagate before signing with the new key.
type ZoneRollover struct {
	mu        sync.Mutex
	zone      *Zone
	oldZSK    crypto.Signer
	oldTag    uint16
	newZSK    crypto.Signer
	newTag    uint16
	phase     RolloverPhase
	startTime time.Time

	oldKSK    crypto.Signer
	oldKSKTag uint16
	newKSK    crypto.Signer
	newKSKTag uint16
	kskPhase  RolloverPhase
	kskStart  time.Time

	// now is overridable in tests; production uses time.Now.
	now func() time.Time

	stopCh   chan struct{}
	stopOnce sync.Once
}

func (r *ZoneRollover) currentTime() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

func (r *ZoneRollover) Phase() RolloverPhase {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.phase
}

func (r *ZoneRollover) OldZSK() crypto.Signer {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.phase == RolloverPublishing || r.phase == RolloverActive {
		return r.oldZSK
	}
	return nil
}

func (r *ZoneRollover) OldZSKTag() uint16 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.oldTag
}

func (r *ZoneRollover) NewZSK() crypto.Signer {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.phase == RolloverPublishing || r.phase == RolloverActive {
		return r.newZSK
	}
	return nil
}

func (r *ZoneRollover) NewZSKTag() uint16 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.newTag
}

// SigningKey returns the ZSK currently used to sign RRsets.
func (r *ZoneRollover) SigningKey() crypto.Signer {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch r.phase {
	case RolloverPublishing:
		return r.oldZSK
	case RolloverActive, RolloverIdle:
		return r.zone.ZSKKey
	default:
		return r.zone.ZSKKey
	}
}

// ActiveKSK returns the new KSK once it has taken over DNSKEY signing, or nil
// while the rollover is idle or still pre-publishing the new key.
func (r *ZoneRollover) ActiveKSK() crypto.Signer {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.kskPhase == RolloverActive {
		return r.newKSK
	}
	return nil
}

func (r *ZoneRollover) SigningTag() uint16 {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch r.phase {
	case RolloverPublishing:
		return r.oldTag
	case RolloverActive:
		return r.newTag
	default:
		return zskKeyTag(r.zone)
	}
}

func (r *ZoneRollover) OldDNSKEYRecord() *DNSKEYRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dnskeyRecordLocked(r.oldZSK, 256)
}

// KSKPhase reports the current KSK rollover state.
func (r *ZoneRollover) KSKPhase() RolloverPhase {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.kskPhase
}

func (r *ZoneRollover) OldKSK() crypto.Signer {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.kskPhase == RolloverPublishing || r.kskPhase == RolloverActive {
		return r.oldKSK
	}
	return nil
}

func (r *ZoneRollover) NewKSK() crypto.Signer {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.kskPhase == RolloverPublishing || r.kskPhase == RolloverActive {
		return r.newKSK
	}
	return nil
}

// OldKSKRecord returns the retired KSK that stays published during the
// double-KSK phase, or nil when no KSK rollover is in flight.
func (r *ZoneRollover) OldKSKRecord() *DNSKEYRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dnskeyRecordLocked(r.oldKSK, 257)
}

// NewKSKRecord returns the pre-published KSK during the publishing phase.
func (r *ZoneRollover) NewKSKRecord() *DNSKEYRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dnskeyRecordLocked(r.newKSK, 257)
}

func (r *ZoneRollover) dnskeyRecordLocked(key crypto.Signer, flags uint16) *DNSKEYRecord {
	if key == nil || r.zone.DNSSEC == nil {
		return nil
	}
	rec := BuildDNSKEYRecord(r.zone.Name, key, r.zone.DNSSEC.Algorithm, r.zone.SOA().TTLSec)
	if rec != nil {
		rec.Flags = flags
	}
	return rec
}

func ScheduleZSKRollover(zone *Zone, zskLifetimeDays, overlapDays, prePublishDays int) *ZoneRollover {
	if zone == nil || zone.DNSSEC == nil {
		return nil
	}
	now := time.Now()
	rr := &ZoneRollover{
		zone:      zone,
		phase:     RolloverIdle,
		startTime: now,
		kskPhase:  RolloverIdle,
		kskStart:  now,
		stopCh:    make(chan struct{}),
	}
	go rr.runRolloverLoop(zskLifetimeDays, overlapDays, prePublishDays, defaultKSKDays, defaultKSKOverlap)
	return rr
}

const (
	defaultKSKDays    = 365
	defaultKSKOverlap = 30
)

func (r *ZoneRollover) runRolloverLoop(lifetimeDays, overlapDays, prePublishDays, kskLifetimeDays, kskOverlapDays int) {
	if lifetimeDays <= 0 {
		lifetimeDays = 30
	}
	if overlapDays <= 0 {
		overlapDays = 7
	}
	if prePublishDays <= 0 {
		prePublishDays = 2
	}
	if kskLifetimeDays <= 0 {
		kskLifetimeDays = defaultKSKDays
	}
	if kskOverlapDays <= 0 {
		kskOverlapDays = defaultKSKOverlap
	}
	lifetime := time.Duration(lifetimeDays) * 24 * time.Hour
	overlap := time.Duration(overlapDays) * 24 * time.Hour
	prePub := time.Duration(prePublishDays) * 24 * time.Hour
	kskLifetime := time.Duration(kskLifetimeDays) * 24 * time.Hour
	kskOverlap := time.Duration(kskOverlapDays) * 24 * time.Hour

	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			r.tick(r.currentTime(), lifetime, overlap, prePub, kskLifetime, kskOverlap)
		case <-r.stopCh:
			return
		}
	}
}

// tick advances both rollover state machines. It is driven by the daily
// ticker in production and called directly by tests with synthetic times.
func (r *ZoneRollover) tick(now time.Time, lifetime, overlap, prePub, kskLifetime, kskOverlap time.Duration) {
	r.tickZSK(now, lifetime, overlap, prePub)
	r.tickKSK(now, kskLifetime, kskOverlap, prePub)
}

func (r *ZoneRollover) tickZSK(now time.Time, lifetime, overlap, prePub time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.zone.DNSSEC == nil {
		return
	}
	elapsed := now.Sub(r.startTime)

	switch r.phase {
	case RolloverIdle:
		if elapsed >= lifetime-prePub {
			oldKey := r.zone.ZSKKey
			newKey, err := generateZSK(r.zone.DNSSEC.Algorithm)
			if err != nil {
				slog.Error("ZSK rollover: failed to generate new key", "zone", r.zone.Name, "error", err)
				return
			}
			newTag := computeZSKTag(newKey, r.zone)
			r.oldZSK = oldKey
			r.oldTag = zskKeyTag(r.zone)
			r.newZSK = newKey
			r.newTag = newTag
			r.phase = RolloverPublishing
			slog.Info("ZSK rollover: publishing new key (pre-publish)", "zone", r.zone.Name, "newTag", newTag, "oldTag", r.oldTag)
		}

	case RolloverPublishing:
		if elapsed >= lifetime {
			r.zone.ZSKKey = r.newZSK
			r.phase = RolloverActive
			slog.Info("ZSK rollover: new key active", "zone", r.zone.Name, "tag", r.newTag)
		}

	case RolloverActive:
		if elapsed >= lifetime+overlap {
			r.phase = RolloverCleanup
			slog.Info("ZSK rollover: cleaning up old key", "zone", r.zone.Name, "oldTag", r.oldTag)
		}

	case RolloverCleanup:
		r.oldZSK = nil
		r.phase = RolloverIdle
		r.startTime = now
		slog.Info("ZSK rollover: cycle complete", "zone", r.zone.Name)
	}
}

func (r *ZoneRollover) tickKSK(now time.Time, lifetime, overlap, prePub time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.zone.DNSSEC == nil {
		return
	}
	elapsed := now.Sub(r.kskStart)

	// The DS record must be visible in the parent for at least two parent-TTLs
	// before the child switches signing keys. The parent TTL is not knowable
	// here, so the zone's SOA TTL is used as a conservative proxy, and the
	// configured PrePublish window acts as a floor.
	dsDelay := prePub
	if soa := r.zone.SOA(); soa != nil {
		if parentTTL := 2 * time.Duration(soa.TTLSec) * time.Second; parentTTL > dsDelay {
			dsDelay = parentTTL
		}
	}

	switch r.kskPhase {
	case RolloverIdle:
		// Pre-publish the new KSK early enough that resolvers cache it before
		// the DS record changes in the parent.
		prepublish := lifetime - dsDelay
		if prepublish < 0 {
			prepublish = 0
		}
		if elapsed >= prepublish {
			newKey, err := generateZSK(r.zone.DNSSEC.Algorithm)
			if err != nil {
				slog.Error("KSK rollover: failed to generate new key", "zone", r.zone.Name, "error", err)
				return
			}
			r.oldKSK = r.zone.SigningKey
			r.oldKSKTag = computeKeyTag(r.zone.SigningKey, r.zone)
			r.newKSK = newKey
			r.newKSKTag = computeKeyTag(newKey, r.zone)
			r.kskPhase = RolloverPublishing
			slog.Info("KSK rollover: publishing new key", "zone", r.zone.Name, "newTag", r.newKSKTag, "oldTag", r.oldKSKTag)
		}

	case RolloverPublishing:
		// The DS record has had the whole pre-publish window to propagate
		// (2x the parent TTL at minimum). Start signing the DNSKEY RRset with
		// the new KSK while the old one stays published.
		if elapsed >= lifetime {
			r.kskPhase = RolloverActive
			slog.Info("KSK rollover: new KSK active", "zone", r.zone.Name, "tag", r.newKSKTag)
		}

	case RolloverActive:
		if elapsed >= lifetime+overlap {
			r.kskPhase = RolloverCleanup
			slog.Info("KSK rollover: removing old KSK", "zone", r.zone.Name, "oldTag", r.oldKSKTag)
		}

	case RolloverCleanup:
		r.oldKSK = nil
		r.kskPhase = RolloverIdle
		r.kskStart = now
		slog.Info("KSK rollover: cycle complete", "zone", r.zone.Name)
	}
}

// Stop terminates the rollover goroutine. It is safe to call multiple times.
func (r *ZoneRollover) Stop() {
	r.stopOnce.Do(func() {
		if r.stopCh != nil {
			close(r.stopCh)
		}
	})
}

func generateZSK(algorithm uint8) (crypto.Signer, error) {
	switch algorithm {
	case dns.AlgECDSAP256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case dns.AlgECDSAP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	default:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
}

func computeZSKTag(key crypto.Signer, z *Zone) uint16 {
	return computeKeyTag(key, z)
}

func computeKeyTag(key crypto.Signer, z *Zone) uint16 {
	if key == nil || z.DNSSEC == nil {
		return 0
	}
	pubWire, err := PublicKeyToWire(key.Public(), z.DNSSEC.Algorithm)
	if err != nil {
		return 0
	}
	return ComputeKeyTag(pubWire, z.DNSSEC.Algorithm, z.Name)
}

func zskKeyTag(z *Zone) uint16 {
	if z.ZSKKey == nil {
		return 0
	}
	return computeZSKTag(z.ZSKKey, z)
}

func BuildDNSKEYSet(zone *Zone, ksk crypto.Signer, zsk crypto.Signer) ([]Record, uint16, uint16) {
	kskRecord := BuildDNSKEYRecord(zone.Name, ksk, zone.DNSSEC.Algorithm, zone.SOA().TTLSec)
	kskRecord.Flags = 257
	kskWire, _ := kskRecord.RData()
	kskTag := ComputeKeyTag(kskWire, zone.DNSSEC.Algorithm, zone.Name)

	zskRecord := BuildDNSKEYRecord(zone.Name, zsk, zone.DNSSEC.Algorithm, zone.SOA().TTLSec)
	zskRecord.Flags = 256
	zskWire, _ := zskRecord.RData()
	zskTag := ComputeKeyTag(zskWire, zone.DNSSEC.Algorithm, zone.Name)

	return []Record{kskRecord, zskRecord}, kskTag, zskTag
}

func InitZoneRollover(zone *Zone, cfg *config.ZoneRolloverConfig) *ZoneRollover {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	if zone == nil || zone.DNSSEC == nil || !zone.DNSSEC.Enabled {
		return nil
	}
	zskLife := cfg.ZSKDays
	if zskLife <= 0 {
		zskLife = 30
	}
	overlap := cfg.Overlap
	if overlap <= 0 {
		overlap = 7
	}
	prePub := cfg.PrePublish
	if prePub <= 0 {
		prePub = 2
	}
	kskLife := cfg.KSKDays
	if kskLife <= 0 {
		kskLife = defaultKSKDays
	}

	if zone.ZSKKey == zone.SigningKey {
		newZSK, err := generateZSK(zone.DNSSEC.Algorithm)
		if err == nil {
			zone.ZSKKey = newZSK
			slog.Info("Generated initial ZSK for zone", "zone", zone.Name)
		}
	}

	now := time.Now()
	rr := &ZoneRollover{
		zone:      zone,
		phase:     RolloverIdle,
		startTime: now,
		kskPhase:  RolloverIdle,
		kskStart:  now,
		stopCh:    make(chan struct{}),
	}
	go rr.runRolloverLoop(zskLife, overlap, prePub, kskLife, overlap)
	return rr
}
