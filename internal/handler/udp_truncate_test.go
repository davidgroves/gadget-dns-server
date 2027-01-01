package handler

import (
	"net"
	"testing"

	"github.com/davidgroves/gadget-dns-server/internal/dnssec"
	"github.com/miekg/dns"
)

type captureWriter struct {
	transport string
	msg       *dns.Msg
}

func (w *captureWriter) LocalAddr() net.Addr {
	addr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:53")
	return addr
}
func (w *captureWriter) RemoteAddr() net.Addr {
	addr, _ := net.ResolveUDPAddr("udp", "192.0.2.9:5300")
	return addr
}
func (w *captureWriter) WriteMsg(m *dns.Msg) error {
	w.msg = m
	return nil
}
func (w *captureWriter) Write([]byte) (int, error) { return 0, nil }
func (w *captureWriter) Close() error              { return nil }
func (w *captureWriter) TsigStatus() error         { return nil }
func (w *captureWriter) TsigTimersOnly(bool)       {}
func (w *captureWriter) Hijack()                   {}
func (w *captureWriter) Transport() string         { return w.transport }

func signedChild(t *testing.T, zone string, alg uint8) *Handler {
	t.Helper()
	ksk, err := dnssec.GenerateKeyPair(dns.Fqdn(zone), alg, true)
	if err != nil {
		t.Fatal(err)
	}
	zsk, err := dnssec.GenerateKeyPair(dns.Fqdn(zone), alg, false)
	if err != nil {
		t.Fatal(err)
	}
	return New(Config{
		Domain: zone,
		Signer: dnssec.NewSigner(zone, ksk, zsk),
	})
}

func serve(h *Handler, transport string, req *dns.Msg) *dns.Msg {
	w := &captureWriter{transport: transport}
	h.ServeDNS(w, req)
	return w.msg
}

func dnskeyQuery(name string, ednsSize uint16, withEDNS bool) *dns.Msg {
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(name), dns.TypeDNSKEY)
	if withEDNS {
		req.SetEdns0(ednsSize, true)
	}
	return req
}

func countType(rrs []dns.RR, rrtype uint16) int {
	n := 0
	for _, rr := range rrs {
		if rr.Header().Rrtype == rrtype {
			n++
		}
	}
	return n
}

func TestUDPTruncatesLargeAlgorithm18DNSKEY(t *testing.T) {
	child := signedChild(t, "alg18.example.com", dnssec.ALG_MLDSA44)
	parent := New(Config{Domain: "example.com"})
	parent.SetAlgorithmZones([]AlgorithmZone{{Name: "alg18.example.com", Handler: child}})

	req := dnskeyQuery("alg18.example.com", 1232, true)
	udp := serve(parent, "UDP", req)
	if udp == nil {
		t.Fatal("no UDP response")
	}
	packed, err := udp.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if !udp.Truncated {
		t.Fatal("UDP DNSKEY larger than 1232 must set TC")
	}
	if len(packed) > 1232 {
		t.Fatalf("UDP response is %d bytes, want at most 1232", len(packed))
	}

	tcp := serve(parent, "TCP", dnskeyQuery("alg18.example.com", 1232, true))
	if tcp.Truncated {
		t.Fatal("TCP DNSKEY must not set TC")
	}
	if countType(tcp.Answer, dns.TypeDNSKEY) != 2 {
		t.Fatalf("TCP DNSKEY count=%d want 2", countType(tcp.Answer, dns.TypeDNSKEY))
	}
	if countType(tcp.Answer, dns.TypeRRSIG) != 2 {
		t.Fatalf("TCP DNSKEY RRSIG count=%d want 2", countType(tcp.Answer, dns.TypeRRSIG))
	}
}

func TestUDPTruncatesAlgorithm18DNSKEYWithoutEDNS(t *testing.T) {
	h := signedChild(t, "alg18.example.com", dnssec.ALG_MLDSA44)
	msg := serve(h, "UDP", dnskeyQuery("alg18.example.com", 0, false))
	packed, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if !msg.Truncated {
		t.Fatal("UDP DNSKEY without EDNS must set TC")
	}
	if len(packed) > 512 {
		t.Fatalf("UDP response without EDNS is %d bytes, want at most 512", len(packed))
	}
}

func TestUDPKeepsSmallAlgorithm13DNSKEY(t *testing.T) {
	h := signedChild(t, "alg13.example.com", dnssec.ALG_ECDSAP256SHA256)
	msg := serve(h, "UDP", dnskeyQuery("alg13.example.com", 1232, true))
	packed, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if msg.Truncated {
		t.Fatal("algorithm 13 DNSKEY fits in 1232 bytes and must not set TC")
	}
	if len(packed) > 1232 {
		t.Fatalf("algorithm 13 DNSKEY response is %d bytes", len(packed))
	}
	if countType(msg.Answer, dns.TypeDNSKEY) != 2 || countType(msg.Answer, dns.TypeRRSIG) != 2 {
		t.Fatalf("algorithm 13 DNSKEY answer=%v", msg.Answer)
	}
}

func TestUDPPayloadLimit(t *testing.T) {
	if got := udpPayloadLimit(new(dns.Msg)); got != 512 {
		t.Fatalf("no EDNS limit=%d want 512", got)
	}
	req := new(dns.Msg)
	req.SetEdns0(200, false)
	if got := udpPayloadLimit(req); got != 512 {
		t.Fatalf("small EDNS limit=%d want 512", got)
	}
	req.SetEdns0(1232, false)
	if got := udpPayloadLimit(req); got != 1232 {
		t.Fatalf("EDNS limit=%d want 1232", got)
	}
	req.SetEdns0(8192, false)
	if got := udpPayloadLimit(req); got != 4096 {
		t.Fatalf("large EDNS limit=%d want 4096", got)
	}
}
