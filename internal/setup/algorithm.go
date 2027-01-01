package setup

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/davidgroves/gadget-dns-server/internal/config"
	"github.com/davidgroves/gadget-dns-server/internal/dnssec"
	"github.com/davidgroves/gadget-dns-server/internal/handler"
	"github.com/miekg/dns"
)

func algorithmZoneNames(cfg *config.Config) []string {
	if cfg == nil || cfg.Domain == "" {
		return nil
	}
	names := make([]string, 0, len(cfg.DNSSECAlgorithmZones))
	for _, alg := range cfg.DNSSECAlgorithmZones {
		names = append(names, fmt.Sprintf("alg%d.%s", alg, cfg.Domain))
	}
	return names
}

func algorithmKeyDir(cfg *config.Config) string {
	if cfg.DNSSECAlgorithmKeyDir != "" {
		return cfg.DNSSECAlgorithmKeyDir
	}
	if cfg.DNSSECKSKPath != "" {
		return filepath.Dir(cfg.DNSSECKSKPath)
	}
	return "keys"
}

// AttachAlgorithmZones loads or creates child-zone keys and attaches signed child handlers to parent.
func AttachAlgorithmZones(parent *handler.Handler, cfg *config.Config, serverIPs []net.IP, overrides handler.Config) error {
	if parent == nil || cfg == nil || len(cfg.DNSSECAlgorithmZones) == 0 {
		return nil
	}
	if !cfg.DNSSEC {
		return fmt.Errorf("dnssec_algorithm_zones requires dnssec")
	}
	keyDir := algorithmKeyDir(cfg)
	inception := config.ParseRRSIGDuration(cfg.DNSSECRRSIGInception, time.Hour)
	validity := config.ParseRRSIGDuration(cfg.DNSSECRRSIGValidity, 24*time.Hour)
	zones := make([]handler.AlgorithmZone, 0, len(cfg.DNSSECAlgorithmZones))
	for _, algN := range cfg.DNSSECAlgorithmZones {
		alg := uint8(algN)
		zone := fmt.Sprintf("alg%d.%s", alg, cfg.Domain)
		dir := filepath.Join(keyDir, fmt.Sprintf("alg%d", alg))
		kskPath := filepath.Join(dir, "ksk")
		zskPath := filepath.Join(dir, "zsk")
		if err := ensureKeyPair(dns.Fqdn(zone), kskPath, alg, true); err != nil {
			return fmt.Errorf("alg%d KSK: %w", alg, err)
		}
		if err := ensureKeyPair(dns.Fqdn(zone), zskPath, alg, false); err != nil {
			return fmt.Errorf("alg%d ZSK: %w", alg, err)
		}
		ksk, err := dnssec.LoadKeyPair(dns.Fqdn(zone), kskPath, alg, true)
		if err != nil {
			return fmt.Errorf("load alg%d KSK: %w", alg, err)
		}
		zsk, err := dnssec.LoadKeyPair(dns.Fqdn(zone), zskPath, alg, false)
		if err != nil {
			return fmt.Errorf("load alg%d ZSK: %w", alg, err)
		}
		signer := dnssec.NewSigner(zone, ksk, zsk, dnssec.WithRRSIGValidity(inception, validity))
		child := handler.New(handler.Config{
			Domain:           zone,
			Hostname:         cfg.Hostname,
			Version:          overrides.Version,
			ServerIPs:        serverIPs,
			SOAMname:         cfg.SOAMname,
			SOARname:         cfg.SOARname,
			SOASerial:        cfg.SOASerial,
			SOARefresh:       cfg.SOARefresh,
			SOARetry:         cfg.SOARetry,
			SOAExpire:        cfg.SOAExpire,
			SOAMinttl:        cfg.SOAMinttl,
			Signer:           signer,
			PublishCDS:       cfg.DNSSECPublishCDS,
			DiagRecorder:     overrides.DiagRecorder,
			EntropyRecorder:  overrides.EntropyRecorder,
			QnameMinRecorder: overrides.QnameMinRecorder,
			MetricsRecorder:  overrides.MetricsRecorder,
		})
		var ds *dns.DS
		if raw := dnssec.DSFromDNSKEY(ksk.DNSKEY); raw != nil {
			ds = raw
			ds.Hdr.Name = dns.Fqdn(zone)
		}
		zones = append(zones, handler.AlgorithmZone{Name: zone, Handler: child, DS: ds})
	}
	parent.SetAlgorithmZones(zones)
	return nil
}

func ensureKeyPair(zone, pathPrefix string, alg uint8, ksk bool) error {
	keyPath := pathPrefix + ".key"
	privPath := pathPrefix + ".private"
	_, keyErr := os.Stat(keyPath)
	_, privErr := os.Stat(privPath)
	if keyErr == nil && privErr == nil {
		return nil
	}
	if keyErr != nil && !os.IsNotExist(keyErr) {
		return keyErr
	}
	if privErr != nil && !os.IsNotExist(privErr) {
		return privErr
	}
	kp, err := dnssec.GenerateKeyPair(zone, alg, ksk)
	if err != nil {
		return err
	}
	return dnssec.WriteKeyPair(kp, pathPrefix)
}
