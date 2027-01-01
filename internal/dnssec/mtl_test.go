package dnssec

import (
	"encoding/base64"
	"net"
	"testing"

	"github.com/davidgroves/gadget-dns-server/internal/handler"
	"github.com/miekg/dns"
)

func TestMTLBatchVerifyAndSigTag(t *testing.T) {
	ksk, err := GenerateKeyPair("alg19.example.com.", ALG_MTLMLDSA44, true)
	if err != nil {
		t.Fatal(err)
	}
	zsk, err := GenerateKeyPair("alg19.example.com.", ALG_MTLMLDSA44, false)
	if err != nil {
		t.Fatal(err)
	}
	signer := NewSigner("alg19.example.com", ksk, zsk)
	h := handler.New(handler.Config{
		Domain:    "alg19.example.com",
		ServerIPs: []net.IP{net.ParseIP("192.0.2.10")},
		Signer:    signer,
	})

	req := new(dns.Msg)
	req.SetQuestion("myip.alg19.example.com.", dns.TypeA)
	req.SetEdns0(4096, true)
	addr, _ := net.ResolveUDPAddr("udp", "192.0.2.55:12345")
	msg := h.Handle(req, addr, "udp")
	sig := firstRRSIG(msg.Answer, dns.TypeA)
	if sig == nil {
		t.Fatal("missing A RRSIG")
	}
	if sig.Algorithm != ALG_MTLMLDSA44 {
		t.Fatalf("algorithm=%d", sig.Algorithm)
	}
	full, err := base64.StdEncoding.DecodeString(sig.Signature)
	if err != nil {
		t.Fatal(err)
	}
	var rrset []dns.RR
	for _, rr := range msg.Answer {
		if rr.Header().Rrtype == dns.TypeA {
			rrset = append(rrset, rr)
		}
	}
	if err := VerifyRRset(sig, rrset, zsk.DNSKEY); err != nil {
		t.Fatal(err)
	}
	tag, err := MTLSigTag(full)
	if err != nil {
		t.Fatal(err)
	}

	req2 := new(dns.Msg)
	req2.SetQuestion("myip.alg19.example.com.", dns.TypeA)
	req2.SetEdns0(4096, true)
	req2.IsEdns0().Option = append(req2.IsEdns0().Option, &dns.EDNS0_LOCAL{Code: SigTagOption, Data: tag})
	msg2 := h.Handle(req2, addr, "udp")
	sig2 := firstRRSIG(msg2.Answer, dns.TypeA)
	if sig2 == nil {
		t.Fatal("missing condensed A RRSIG")
	}
	condensed, err := base64.StdEncoding.DecodeString(sig2.Signature)
	if err != nil {
		t.Fatal(err)
	}
	if len(condensed) >= len(full) {
		t.Fatalf("condensed signature length %d, full %d", len(condensed), len(full))
	}
	parsed, err := parseMTLSignature(condensed)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.ladder != nil {
		t.Fatal("SigTag response should omit the signed ladder")
	}

	req3 := new(dns.Msg)
	req3.SetQuestion("myip.alg19.example.com.", dns.TypeA)
	req3.SetEdns0(4096, true)
	stale := append([]byte(nil), tag...)
	stale[0] ^= 0xff
	req3.IsEdns0().Option = append(req3.IsEdns0().Option, &dns.EDNS0_LOCAL{Code: SigTagOption, Data: stale})
	msg3 := h.Handle(req3, addr, "udp")
	sig3 := firstRRSIG(msg3.Answer, dns.TypeA)
	if sig3 == nil {
		t.Fatal("missing full A RRSIG for stale SigTag")
	}
	staleSig, err := base64.StdEncoding.DecodeString(sig3.Signature)
	if err != nil {
		t.Fatal(err)
	}
	if len(staleSig) <= len(condensed) {
		t.Fatalf("stale SigTag length %d, condensed %d", len(staleSig), len(condensed))
	}
}

func firstRRSIG(rrs []dns.RR, covered uint16) *dns.RRSIG {
	for _, rr := range rrs {
		if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == covered {
			return sig
		}
	}
	return nil
}
