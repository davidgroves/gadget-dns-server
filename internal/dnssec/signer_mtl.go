package dnssec

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"time"

	"github.com/miekg/dns"
)

const mtlCacheLimit = 8192

type mtlCacheEntry struct {
	rrsig     *dns.RRSIG
	full      []byte
	condensed []byte
	tag       []byte
}

type mtlJob struct {
	section *[]dns.RR
	rrset   []dns.RR
	key     *KeyPair
	rrsig   *dns.RRSIG
	tbs     []byte
	cache   bool
	wrong   bool
}

func (s *Signer) usesMTL() bool {
	return s.zsk != nil && s.zsk.DNSKEY != nil && s.zsk.DNSKEY.Algorithm == ALG_MTLMLDSA44
}

func (s *Signer) signResponseMTL(msg *dns.Msg, req *dns.Msg, qnameFQDN string, qtype uint16, inception, expiration, expiredInception, expiredExpiration, futureInception, futureExpiration int64) error {
	var jobs []mtlJob
	jobs = append(jobs, s.collectMTLJobs(&msg.Answer, inception, expiration, expiredInception, expiredExpiration, futureInception, futureExpiration)...)
	jobs = append(jobs, s.collectMTLJobs(&msg.Ns, inception, expiration, expiredInception, expiredExpiration, futureInception, futureExpiration)...)

	isNoData := msg.Rcode == dns.RcodeSuccess && len(msg.Answer) == 0 && len(msg.Ns) > 0 && msg.Ns[0].Header().Rrtype == dns.TypeSOA
	nsecMissingFQDN := s.dnssecFailedFQDN("nsec-missing")
	nsec3InsteadFQDN := s.dnssecFailedFQDN("nsec3-instead")
	if msg.Rcode == dns.RcodeNameError || isNoData {
		if qnameFQDN == nsecMissingFQDN {
			// Skip NSEC entirely so validators see denial without NSEC
		} else if qnameFQDN == nsec3InsteadFQDN {
			nsec3 := s.nsec3ForName(qnameFQDN, qtype, isNoData)
			msg.Ns = append(msg.Ns, nsec3...)
		} else {
			nsecs := s.nsecForName(qnameFQDN, qtype, isNoData)
			msg.Ns = append(msg.Ns, nsecs...)
			if msg.Rcode == dns.RcodeNameError {
				if wc := s.nsecForWildcard(); wc != nil {
					msg.Ns = append(msg.Ns, wc)
				}
			}
			var nsecRRs []dns.RR
			for _, rr := range msg.Ns {
				if rr.Header().Rrtype == dns.TypeNSEC {
					nsecRRs = append(nsecRRs, rr)
				}
			}
			for _, rrset := range groupRRSet(nsecRRs) {
				if len(rrset) == 0 {
					continue
				}
				job, err := s.newMTLJob(&msg.Ns, rrset, s.zsk, inception, expiration)
				if err != nil {
					return err
				}
				jobs = append(jobs, job)
			}
		}
	}

	if err := s.finishMTLJobs(jobs, SigTagFromRequest(req)); err != nil {
		return err
	}
	return nil
}

func (s *Signer) collectMTLJobs(rrs *[]dns.RR, inception, expiration, expiredInception, expiredExpiration, futureInception, futureExpiration int64) []mtlJob {
	groups := groupRRSet(*rrs)
	rrsigExpiredFQDN := s.dnssecFailedFQDN("rrsig-expired")
	rrsigFutureFQDN := s.dnssecFailedFQDN("rrsig-future")
	rrsigMissingFQDN := s.dnssecFailedFQDN("rrsig-missing")
	var jobs []mtlJob
	for _, rrset := range groups {
		if len(rrset) == 0 {
			continue
		}
		owner := fqdnForCompare(rrset[0].Header().Name)
		inc, exp := inception, expiration
		cache := true
		if owner == rrsigExpiredFQDN {
			inc, exp = expiredInception, expiredExpiration
			cache = false
		} else if owner == rrsigFutureFQDN {
			inc, exp = futureInception, futureExpiration
			cache = false
		}
		if owner == rrsigMissingFQDN {
			continue
		}
		var keys []*KeyPair
		switch rrset[0].Header().Rrtype {
		case dns.TypeDNSKEY:
			keys = []*KeyPair{s.ksk, s.zsk}
		case dns.TypeCDS:
			keys = []*KeyPair{s.ksk}
		default:
			keys = []*KeyPair{s.zsk}
		}
		for _, kp := range keys {
			job, err := s.newMTLJob(rrs, rrset, kp, inc, exp)
			if err != nil {
				continue
			}
			job.cache = cache && s.normalMTLOwner(owner)
			jobs = append(jobs, job)
		}
	}
	return jobs
}

func (s *Signer) normalMTLOwner(owner string) bool {
	for _, fail := range []string{"sig-fail", "rrsig-wrong-alg", "rrsig-wrong-rrset", "rrsig-expired", "rrsig-future"} {
		if owner == s.dnssecFailedFQDN(fail) {
			return false
		}
	}
	return true
}

func (s *Signer) newMTLJob(section *[]dns.RR, rrset []dns.RR, kp *KeyPair, inception, expiration int64) (mtlJob, error) {
	h := rrset[0].Header()
	rrsig := &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: h.Name, Rrtype: dns.TypeRRSIG, Class: h.Class, Ttl: h.Ttl},
		TypeCovered: h.Rrtype,
		Algorithm:   kp.DNSKEY.Algorithm,
		Labels:      uint8(dns.CountLabel(h.Name)),
		OrigTtl:     h.Ttl,
		Expiration:  uint32(expiration),
		Inception:   uint32(inception),
		KeyTag:      kp.DNSKEY.KeyTag(),
		SignerName:  s.zoneFQDN,
	}
	signSet := rrset
	wrong := fqdnForCompare(h.Name) == s.dnssecFailedFQDN("rrsig-wrong-rrset")
	if wrong {
		signSet = []dns.RR{&dns.SOA{
			Hdr:     dns.RR_Header{Name: s.zoneFQDN, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 3600},
			Ns:      ".",
			Mbox:    ".",
			Serial:  1,
			Refresh: 3600,
			Retry:   600,
			Expire:  86400,
			Minttl:  300,
		}}
		rrsig.TypeCovered = h.Rrtype
		rrsig.Labels = uint8(dns.CountLabel(h.Name))
		rrsig.OrigTtl = h.Ttl
	}
	tbs, err := SignedData(rrsig, signSet)
	if err != nil {
		return mtlJob{}, err
	}
	return mtlJob{section: section, rrset: rrset, key: kp, rrsig: rrsig, tbs: tbs, wrong: wrong, cache: !wrong}, nil
}

func (s *Signer) finishMTLJobs(jobs []mtlJob, sigTag []byte) error {
	now := uint32(time.Now().UTC().Unix())
	pending := map[*KeyPair][]int{}
	for i := range jobs {
		job := &jobs[i]
		if job.cache {
			if cached, ok := s.lookupMTL(job); ok && cached.rrsig.Inception <= now && now <= cached.rrsig.Expiration {
				job.rrsig = dns.Copy(cached.rrsig).(*dns.RRSIG)
				s.emitMTL(job, cached, sigTag)
				continue
			}
		}
		pending[job.key] = append(pending[job.key], i)
	}
	for kp, idxs := range pending {
		msgs := make([][]byte, len(idxs))
		for i, idx := range idxs {
			msgs[i] = jobs[idx].tbs
		}
		sigs, err := signMTLBatch(kp, msgs)
		if err != nil {
			return err
		}
		for i, idx := range idxs {
			job := &jobs[idx]
			full := sigs[i]
			job.rrsig.Signature = base64.StdEncoding.EncodeToString(full)
			condensed, err := MTLCondensed(full)
			if err != nil {
				return err
			}
			tag, err := MTLSigTag(full)
			if err != nil {
				return err
			}
			entry := mtlCacheEntry{
				rrsig:     dns.Copy(job.rrsig).(*dns.RRSIG),
				full:      full,
				condensed: condensed,
				tag:       tag,
			}
			if job.cache {
				s.storeMTL(job, entry)
			}
			s.applyMTLFailCases(job)
			s.emitMTL(job, entry, sigTag)
		}
	}
	return nil
}

func (s *Signer) emitMTL(job *mtlJob, entry mtlCacheEntry, sigTag []byte) {
	out := dns.Copy(job.rrsig).(*dns.RRSIG)
	if len(sigTag) == sigTagLen && len(entry.tag) == sigTagLen && string(sigTag) == string(entry.tag) && len(entry.condensed) > 0 {
		out.Signature = base64.StdEncoding.EncodeToString(entry.condensed)
	} else if len(entry.full) > 0 && out.Signature == "" {
		out.Signature = base64.StdEncoding.EncodeToString(entry.full)
	}
	*job.section = append(*job.section, out)
}

func (s *Signer) applyMTLFailCases(job *mtlJob) {
	h := job.rrset[0].Header()
	sigFailFQDN := s.dnssecFailedFQDN("sig-fail")
	if fqdnForCompare(h.Name) == sigFailFQDN && h.Rrtype != dns.TypeNSEC {
		sig, err := base64.StdEncoding.DecodeString(job.rrsig.Signature)
		if err == nil {
			for i := range sig {
				sig[i] ^= 0xff
			}
			job.rrsig.Signature = base64.StdEncoding.EncodeToString(sig)
		}
	}
	if fqdnForCompare(h.Name) == s.dnssecFailedFQDN("rrsig-wrong-alg") {
		job.rrsig.Algorithm = dns.ECDSAP256SHA256
	}
}

func (s *Signer) cacheKey(job *mtlJob) string {
	h := sha256.New()
	var tag [2]byte
	binary.BigEndian.PutUint16(tag[:], job.key.DNSKEY.KeyTag())
	_, _ = h.Write(tag[:])
	if len(job.rrset) > 0 {
		hdr := job.rrset[0].Header()
		_, _ = h.Write([]byte(fqdnForCompare(hdr.Name)))
		var typ [2]byte
		binary.BigEndian.PutUint16(typ[:], hdr.Rrtype)
		_, _ = h.Write(typ[:])
	}
	for _, rr := range job.rrset {
		_, _ = h.Write([]byte(rr.String()))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Signer) lookupMTL(job *mtlJob) (mtlCacheEntry, bool) {
	s.mtlMu.Lock()
	defer s.mtlMu.Unlock()
	entry, ok := s.mtlCache[s.cacheKey(job)]
	return entry, ok
}

func (s *Signer) storeMTL(job *mtlJob, entry mtlCacheEntry) {
	s.mtlMu.Lock()
	defer s.mtlMu.Unlock()
	if len(s.mtlCache) >= mtlCacheLimit {
		s.mtlCache = make(map[string]mtlCacheEntry)
	}
	s.mtlCache[s.cacheKey(job)] = entry
}
