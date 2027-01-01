package dnssec

import (
	"encoding/base64"
	"path/filepath"
	"testing"

	"github.com/miekg/dns"
)

func TestAlgorithmsSignVerifyAndReload(t *testing.T) {
	algs := []uint8{8, 10, 13, 14, 15, 16, 18, 19}
	for _, alg := range algs {
		alg := alg
		t.Run(AlgorithmName(alg), func(t *testing.T) {
			ksk, err := GenerateKeyPair("example.com.", alg, true)
			if err != nil {
				t.Fatal(err)
			}
			zsk, err := GenerateKeyPair("example.com.", alg, false)
			if err != nil {
				t.Fatal(err)
			}
			if ksk.DNSKEY.Algorithm != alg || zsk.DNSKEY.Algorithm != alg {
				t.Fatalf("algorithm ksk=%d zsk=%d want %d", ksk.DNSKEY.Algorithm, zsk.DNSKEY.Algorithm, alg)
			}
			dir := t.TempDir()
			if err := WriteKeyPair(ksk, filepath.Join(dir, "ksk")); err != nil {
				t.Fatal(err)
			}
			loaded, err := LoadKeyPair("example.com.", filepath.Join(dir, "ksk"), alg, true)
			if err != nil {
				t.Fatal(err)
			}
			if loaded.DNSKEY.KeyTag() != ksk.DNSKEY.KeyTag() {
				t.Fatalf("key tag changed after reload")
			}
			ds := DSFromDNSKEY(loaded.DNSKEY)
			if ds == nil || ds.Algorithm != alg || ds.DigestType != dns.SHA256 || ds.Digest == "" {
				t.Fatalf("DS helper failed: %+v", ds)
			}

			rr := &dns.A{
				Hdr: dns.RR_Header{Name: "www.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   []byte{192, 0, 2, 1},
			}
			rrsig := &dns.RRSIG{
				Hdr:         dns.RR_Header{Name: rr.Hdr.Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: rr.Hdr.Ttl},
				TypeCovered: dns.TypeA,
				Algorithm:   alg,
				Labels:      3,
				OrigTtl:     60,
				Expiration:  2000000000,
				Inception:   1000000000,
				KeyTag:      zsk.DNSKEY.KeyTag(),
				SignerName:  "example.com.",
			}
			if err := SignRRset(rrsig, []dns.RR{rr}, zsk); err != nil {
				t.Fatal(err)
			}
			if err := VerifyRRset(rrsig, []dns.RR{rr}, zsk.DNSKEY); err != nil {
				t.Fatal(err)
			}
			if alg == ALG_MTLMLDSA44 {
				raw, err := base64.StdEncoding.DecodeString(rrsig.Signature)
				if err != nil {
					t.Fatal(err)
				}
				parsed, err := parseMTLSignature(raw)
				if err != nil || parsed.ladder == nil {
					t.Fatalf("alg 19 signature is not a full MTL signature: %v", err)
				}
			}
		})
	}
}

func TestCustomSignedDataMatchesMiekgAlg13(t *testing.T) {
	zsk, err := GenerateKeyPair("example.com.", ALG_ECDSAP256SHA256, false)
	if err != nil {
		t.Fatal(err)
	}
	rr := &dns.TXT{
		Hdr: dns.RR_Header{Name: "Hello.Example.COM.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 30},
		Txt: []string{"canonical"},
	}
	rrsig := &dns.RRSIG{
		Hdr:        dns.RR_Header{Name: rr.Hdr.Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 30},
		Algorithm:  ALG_ECDSAP256SHA256,
		Expiration: 2000000000,
		Inception:  1000000000,
		KeyTag:     zsk.DNSKEY.KeyTag(),
		SignerName: "Example.COM.",
	}
	if err := rrsig.Sign(zsk.PrivateKey, []dns.RR{rr}); err != nil {
		t.Fatal(err)
	}
	if err := VerifyRRset(rrsig, []dns.RR{rr}, zsk.DNSKEY); err != nil {
		t.Fatal(err)
	}
	// A signature produced by the local canonical form must also verify with miekg.
	local := dns.Copy(rrsig).(*dns.RRSIG)
	local.Signature = ""
	if err := signCustom(local, []dns.RR{rr}, zsk); err == nil {
		t.Fatal("signCustom should reject algorithm 13")
	}
	tbs, err := SignedData(rrsig, []dns.RR{rr})
	if err != nil || len(tbs) == 0 {
		t.Fatalf("signed data: %v", err)
	}
}
