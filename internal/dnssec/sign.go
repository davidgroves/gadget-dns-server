package dnssec

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"fmt"
	"sort"
	"strings"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/miekg/dns"
)

// SignRRset signs rrset and stores the signature on rrsig.
// Algorithms handled by miekg/dns keep that path. Ed448, ML-DSA-44, and MTL use a local signer.
func SignRRset(rrsig *dns.RRSIG, rrset []dns.RR, kp *KeyPair) error {
	if rrsig == nil || kp == nil || kp.DNSKEY == nil || len(rrset) == 0 {
		return fmt.Errorf("sign: missing RRSIG, key, or RRset")
	}
	switch kp.DNSKEY.Algorithm {
	case ALG_ED448, ALG_MLDSA44:
		return signCustom(rrsig, rrset, kp)
	case ALG_MTLMLDSA44:
		tbs, err := SignedData(rrsig, rrset)
		if err != nil {
			return err
		}
		sigs, err := signMTLBatch(kp, [][]byte{tbs})
		if err != nil {
			return err
		}
		rrsig.Signature = base64.StdEncoding.EncodeToString(sigs[0])
		return nil
	default:
		if kp.PrivateKey == nil {
			return fmt.Errorf("sign: missing private key")
		}
		return rrsig.Sign(kp.PrivateKey, rrset)
	}
}

func signCustom(rrsig *dns.RRSIG, rrset []dns.RR, kp *KeyPair) error {
	prepareRRSIG(rrsig, rrset)
	tbs, err := SignedData(rrsig, rrset)
	if err != nil {
		return err
	}
	sig, err := signTBS(kp, tbs)
	if err != nil {
		return err
	}
	rrsig.Signature = base64.StdEncoding.EncodeToString(sig)
	return nil
}

func signTBS(kp *KeyPair, tbs []byte) ([]byte, error) {
	switch kp.DNSKEY.Algorithm {
	case ALG_ED448:
		if len(kp.ed448Priv) != ed448.PrivateKeySize {
			return nil, fmt.Errorf("missing Ed448 private key")
		}
		return ed448.Sign(kp.ed448Priv, tbs, ""), nil
	case ALG_MLDSA44, ALG_MTLMLDSA44:
		if kp.mldsaPriv == nil {
			return nil, fmt.Errorf("missing ML-DSA private key")
		}
		return kp.mldsaPriv.Sign(nil, tbs, nil)
	default:
		return nil, fmt.Errorf("no custom signer for algorithm %d", kp.DNSKEY.Algorithm)
	}
}

// VerifyRRset checks an RRSIG over rrset with dnskey.
// MTL verification requires a full signature that includes the signed ladder.
func VerifyRRset(rrsig *dns.RRSIG, rrset []dns.RR, dnskey *dns.DNSKEY) error {
	if rrsig == nil || dnskey == nil || len(rrset) == 0 {
		return fmt.Errorf("verify: missing RRSIG, DNSKEY, or RRset")
	}
	if rrsig.Algorithm != dnskey.Algorithm || rrsig.KeyTag != dnskey.KeyTag() {
		return fmt.Errorf("verify: RRSIG does not match DNSKEY")
	}
	switch dnskey.Algorithm {
	case ALG_ED448, ALG_MLDSA44, ALG_MTLMLDSA44:
		tbs, err := SignedData(rrsig, rrset)
		if err != nil {
			return err
		}
		sig, err := base64.StdEncoding.DecodeString(rrsig.Signature)
		if err != nil {
			return fmt.Errorf("verify: signature base64: %w", err)
		}
		pub, err := base64.StdEncoding.DecodeString(dnskey.PublicKey)
		if err != nil {
			return fmt.Errorf("verify: public key base64: %w", err)
		}
		switch dnskey.Algorithm {
		case ALG_ED448:
			if !ed448.Verify(ed448.PublicKey(pub), tbs, sig, "") {
				return fmt.Errorf("Ed448 signature verification failed")
			}
			return nil
		case ALG_MLDSA44:
			pk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), pub)
			if err != nil {
				return err
			}
			return mldsa.Verify(pk, tbs, sig, nil)
		default:
			return verifyMTL(pub, tbs, sig)
		}
	default:
		return rrsig.Verify(dnskey, rrset)
	}
}

func prepareRRSIG(rrsig *dns.RRSIG, rrset []dns.RR) {
	h0 := rrset[0].Header()
	rrsig.Hdr.Rrtype = dns.TypeRRSIG
	rrsig.Hdr.Name = h0.Name
	rrsig.Hdr.Class = h0.Class
	if rrsig.OrigTtl == 0 {
		rrsig.OrigTtl = h0.Ttl
	}
	rrsig.TypeCovered = h0.Rrtype
	rrsig.Labels = uint8(dns.CountLabel(h0.Name))
	if strings.HasPrefix(h0.Name, "*") {
		rrsig.Labels--
	}
}

// SignedData returns the RFC 4034 signature input: RRSIG RDATA without the signature, followed by the canonical RRset.
func SignedData(rrsig *dns.RRSIG, rrset []dns.RR) ([]byte, error) {
	var buf bytes.Buffer
	var tmp [512]byte
	off := 0
	put16 := func(v uint16) {
		tmp[off] = byte(v >> 8)
		tmp[off+1] = byte(v)
		off += 2
	}
	put32 := func(v uint32) {
		tmp[off] = byte(v >> 24)
		tmp[off+1] = byte(v >> 16)
		tmp[off+2] = byte(v >> 8)
		tmp[off+3] = byte(v)
		off += 4
	}
	put16(rrsig.TypeCovered)
	tmp[off] = rrsig.Algorithm
	off++
	tmp[off] = rrsig.Labels
	off++
	put32(rrsig.OrigTtl)
	put32(rrsig.Expiration)
	put32(rrsig.Inception)
	put16(rrsig.KeyTag)
	buf.Write(tmp[:off])
	nameWire := make([]byte, 256)
	n, err := dns.PackDomainName(dns.CanonicalName(rrsig.SignerName), nameWire, 0, nil, false)
	if err != nil {
		return nil, err
	}
	buf.Write(nameWire[:n])

	wires, err := canonicalRRset(rrset, rrsig)
	if err != nil {
		return nil, err
	}
	for _, w := range wires {
		buf.Write(w)
	}
	return buf.Bytes(), nil
}

func canonicalRRset(rrset []dns.RR, rrsig *dns.RRSIG) ([][]byte, error) {
	wires := make([][]byte, 0, len(rrset))
	for _, rr := range rrset {
		r1 := dns.Copy(rr)
		h := r1.Header()
		h.Ttl = rrsig.OrigTtl
		labels := dns.SplitDomainName(h.Name)
		if len(labels) > int(rrsig.Labels) {
			h.Name = "*." + strings.Join(labels[len(labels)-int(rrsig.Labels):], ".") + "."
		}
		h.Name = dns.CanonicalName(h.Name)
		lowercaseRDATA(r1)
		wire := make([]byte, dns.Len(r1)+1)
		n, err := dns.PackRR(r1, wire, 0, nil, false)
		if err != nil {
			return nil, err
		}
		wires = append(wires, wire[:n])
	}
	sort.Slice(wires, func(i, j int) bool {
		_, ioff, _ := dns.UnpackDomainName(wires[i], 0)
		_, joff, _ := dns.UnpackDomainName(wires[j], 0)
		return bytes.Compare(wires[i][ioff+10:], wires[j][joff+10:]) < 0
	})
	out := wires[:0]
	for i, w := range wires {
		if i > 0 && bytes.Equal(w, wires[i-1]) {
			continue
		}
		out = append(out, w)
	}
	return out, nil
}

func lowercaseRDATA(rr dns.RR) {
	switch x := rr.(type) {
	case *dns.NS:
		x.Ns = dns.CanonicalName(x.Ns)
	case *dns.CNAME:
		x.Target = dns.CanonicalName(x.Target)
	case *dns.SOA:
		x.Ns = dns.CanonicalName(x.Ns)
		x.Mbox = dns.CanonicalName(x.Mbox)
	case *dns.PTR:
		x.Ptr = dns.CanonicalName(x.Ptr)
	case *dns.MX:
		x.Mx = dns.CanonicalName(x.Mx)
	case *dns.SRV:
		x.Target = dns.CanonicalName(x.Target)
	case *dns.DNAME:
		x.Target = dns.CanonicalName(x.Target)
	}
}
