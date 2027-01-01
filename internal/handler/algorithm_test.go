package handler

import (
	"net"
	"testing"

	"github.com/miekg/dns"
)

type algSigner struct {
	algorithm uint8
}

func (s algSigner) SignResponse(msg *dns.Msg, req *dns.Msg) error {
	for _, section := range [][]dns.RR{msg.Answer, msg.Ns} {
		for _, rr := range section {
			if rr.Header().Rrtype == dns.TypeRRSIG || rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			msg.Answer = append(msg.Answer, &dns.RRSIG{
				Hdr:         dns.RR_Header{Name: rr.Header().Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: rr.Header().Ttl},
				TypeCovered: rr.Header().Rrtype,
				Algorithm:   s.algorithm,
				SignerName:  "signed.",
			})
			break
		}
	}
	return nil
}

func TestAlgorithmChildDelegationAndForcedAlgorithm(t *testing.T) {
	child := New(Config{
		Domain:    "alg18.example.com",
		ServerIPs: []net.IP{net.ParseIP("192.0.2.8")},
		Signer:    algSigner{algorithm: 18},
	})
	parent := New(Config{
		Domain:    "example.com",
		ServerIPs: []net.IP{net.ParseIP("192.0.2.8"), net.ParseIP("2001:db8::8")},
		Signer:    algSigner{algorithm: 13},
	})
	parent.SetAlgorithmZones([]AlgorithmZone{{
		Name:    "alg18.example.com",
		Handler: child,
		DS: &dns.DS{
			Hdr:        dns.RR_Header{Name: "alg18.example.com.", Rrtype: dns.TypeDS, Class: dns.ClassINET},
			KeyTag:     1234,
			Algorithm:  18,
			DigestType: dns.SHA256,
			Digest:     "abcd",
		},
	}})
	addr, _ := net.ResolveUDPAddr("udp", "192.0.2.9:5300")

	dsReq := new(dns.Msg)
	dsReq.SetQuestion("alg18.example.com.", dns.TypeDS)
	dsReq.SetEdns0(4096, true)
	dsMsg := parent.Handle(dsReq, addr, "")
	if len(dsMsg.Answer) < 1 {
		t.Fatal("parent did not answer DS at the child cut")
	}
	ds, ok := dsMsg.Answer[0].(*dns.DS)
	if !ok || ds.Algorithm != 18 {
		t.Fatalf("DS answer = %#v", dsMsg.Answer)
	}
	if !hasAlgorithm(dsMsg.Answer, 13) {
		t.Fatal("DS at the cut should be signed with the parent algorithm")
	}

	nsReq := new(dns.Msg)
	nsReq.SetQuestion("alg18.example.com.", dns.TypeNS)
	nsMsg := parent.Handle(nsReq, addr, "")
	var ns *dns.NS
	for _, rr := range nsMsg.Answer {
		if rec, ok := rr.(*dns.NS); ok {
			ns = rec
		}
	}
	if ns == nil || ns.Ns != "alg18.example.com." {
		t.Fatalf("NS = %#v", nsMsg.Answer)
	}
	if len(nsMsg.Extra) == 0 {
		t.Fatal("expected glue A/AAAA")
	}

	childReq := new(dns.Msg)
	childReq.SetQuestion("myip.alg18.example.com.", dns.TypeTXT)
	childReq.SetEdns0(4096, true)
	childMsg := parent.Handle(childReq, addr, "")
	if childMsg.Rcode != dns.RcodeSuccess || len(childMsg.Answer) == 0 {
		t.Fatalf("child gadget rcode=%d answers=%d", childMsg.Rcode, len(childMsg.Answer))
	}
	if !hasAlgorithm(childMsg.Answer, 18) {
		t.Fatal("child answer should use the forced algorithm")
	}
	if hasAlgorithm(childMsg.Answer, 13) {
		t.Fatal("child answer used the parent algorithm")
	}

	parentReq := new(dns.Msg)
	parentReq.SetQuestion("myip.example.com.", dns.TypeTXT)
	parentReq.SetEdns0(4096, true)
	parentMsg := parent.Handle(parentReq, addr, "")
	if !hasAlgorithm(parentMsg.Answer, 13) {
		t.Fatal("parent gadget should stay on algorithm 13")
	}
}

func hasAlgorithm(rrs []dns.RR, alg uint8) bool {
	for _, rr := range rrs {
		if sig, ok := rr.(*dns.RRSIG); ok && sig.Algorithm == alg {
			return true
		}
	}
	return false
}
