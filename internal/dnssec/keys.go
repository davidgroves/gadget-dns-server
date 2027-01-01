package dnssec

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/miekg/dns"
)

// Algorithm constants (DNSSEC algorithm numbers).
const (
	ALG_RSASHA256       = 8  // RFC 5702
	ALG_RSASHA512       = 10 // RFC 5702
	ALG_ECDSAP256SHA256 = 13 // RFC 6605
	ALG_ECDSAP384SHA384 = 14 // RFC 6605
	ALG_ED25519         = 15 // RFC 8080
	ALG_ED448           = 16 // RFC 8080
	ALG_MLDSA44         = 18 // draft-westerbaan-dnssec-mldsa
	ALG_MTLMLDSA44      = 19 // draft-kaizer-dnsop-ml-dsa-mtl-dnssec
)

// KeyPair holds a private key and its DNSKEY for signing.
type KeyPair struct {
	PrivateKey crypto.Signer
	DNSKEY     *dns.DNSKEY

	ed448Priv ed448.PrivateKey
	mldsaPriv *mldsa.PrivateKey
}

// GenerateKeyPair generates a KSK or ZSK in the given algorithm.
// ksk: true for KSK (SEP bit set), false for ZSK.
func GenerateKeyPair(zone string, alg uint8, ksk bool) (*KeyPair, error) {
	if !SupportedAlgorithm(alg) {
		return nil, fmt.Errorf("unsupported DNSSEC algorithm %d", alg)
	}
	zone = dns.Fqdn(zone)
	flags := uint16(dns.ZONE)
	if ksk {
		flags |= dns.SEP
	}
	key := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     flags,
		Protocol:  3,
		Algorithm: alg,
	}
	switch alg {
	case ALG_ED448:
		return generateEd448(key)
	case ALG_MLDSA44, ALG_MTLMLDSA44:
		return generateMLDSA(key)
	default:
		priv, err := key.Generate(keyBits(alg))
		if err != nil {
			return nil, err
		}
		signer, ok := priv.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("generated key is not a crypto.Signer")
		}
		return &KeyPair{PrivateKey: signer, DNSKEY: key}, nil
	}
}

func keyBits(alg uint8) int {
	switch alg {
	case dns.RSASHA256, dns.RSASHA512:
		return 2048
	case dns.ECDSAP384SHA384:
		return 384
	case dns.ECDSAP256SHA256, dns.ED25519:
		return 256
	default:
		return 256
	}
}

func generateEd448(key *dns.DNSKEY) (*KeyPair, error) {
	pub, priv, err := ed448.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	key.PublicKey = base64.StdEncoding.EncodeToString(pub)
	return &KeyPair{DNSKEY: key, ed448Priv: priv, PrivateKey: ed448Signer{priv}}, nil
}

func generateMLDSA(key *dns.DNSKEY) (*KeyPair, error) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, err
	}
	key.PublicKey = base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	return &KeyPair{DNSKEY: key, mldsaPriv: priv, PrivateKey: priv}, nil
}

// WriteKeyPair writes DNSKEY and private key in BIND-style format.
// pathPrefix is e.g. "/etc/gadget/ksk" -> writes ksk.key and ksk.private.
func WriteKeyPair(kp *KeyPair, pathPrefix string) error {
	base := filepath.Base(pathPrefix)
	if base == "." || base == "/" {
		base = "key"
	}
	dir := filepath.Dir(pathPrefix)
	if dir != "" {
		if err := os.MkdirAll(dir, 0750); err != nil {
			return err
		}
	}
	keyPath := filepath.Join(dir, base+".key")
	privatePath := filepath.Join(dir, base+".private")

	keyLine := kp.DNSKEY.String()
	if err := os.WriteFile(keyPath, []byte(keyLine+"\n"), 0644); err != nil {
		return err
	}
	privateStr, err := privateKeyFile(kp)
	if err != nil {
		return err
	}
	if err := os.WriteFile(privatePath, []byte(privateStr), 0600); err != nil {
		return err
	}
	return nil
}

func privateKeyFile(kp *KeyPair) (string, error) {
	switch kp.DNSKEY.Algorithm {
	case ALG_ED448:
		if len(kp.ed448Priv) != ed448.PrivateKeySize {
			return "", fmt.Errorf("missing Ed448 private key")
		}
		seed := kp.ed448Priv.Seed()
		return fmt.Sprintf("Private-key-format: v1.3\nAlgorithm: 16 (ED448)\nPrivateKey: %s\n", base64.StdEncoding.EncodeToString(seed)), nil
	case ALG_MLDSA44, ALG_MTLMLDSA44:
		if kp.mldsaPriv == nil {
			return "", fmt.Errorf("missing ML-DSA private key")
		}
		name := "MLDSA44"
		if kp.DNSKEY.Algorithm == ALG_MTLMLDSA44 {
			name = "MTLMLDSA44"
		}
		return fmt.Sprintf("Private-key-format: v1.3\nAlgorithm: %d (%s)\nPrivateKey: %s\n", kp.DNSKEY.Algorithm, name, base64.StdEncoding.EncodeToString(kp.mldsaPriv.Bytes())), nil
	default:
		if kp.PrivateKey == nil {
			return "", fmt.Errorf("missing private key")
		}
		return kp.DNSKEY.PrivateKeyString(kp.PrivateKey), nil
	}
}

// LoadKeyPair loads a key pair from pathPrefix (reads pathPrefix.key and pathPrefix.private).
func LoadKeyPair(zone string, pathPrefix string, alg uint8, ksk bool) (*KeyPair, error) {
	_ = zone
	_ = ksk
	base := filepath.Base(pathPrefix)
	if base == "." || base == "/" {
		base = "key"
	}
	dir := filepath.Dir(pathPrefix)
	keyPath := filepath.Join(dir, base+".key")
	privatePath := filepath.Join(dir, base+".private")

	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", keyPath, err)
	}
	rr, err := dns.NewRR(strings.TrimSpace(string(keyData)))
	if err != nil {
		return nil, fmt.Errorf("parse DNSKEY: %w", err)
	}
	dnskey, ok := rr.(*dns.DNSKEY)
	if !ok {
		return nil, fmt.Errorf("not a DNSKEY record")
	}
	if alg != 0 && dnskey.Algorithm != alg {
		return nil, fmt.Errorf("DNSKEY algorithm %d does not match requested %d", dnskey.Algorithm, alg)
	}
	if !SupportedAlgorithm(dnskey.Algorithm) {
		return nil, fmt.Errorf("unsupported DNSKEY algorithm %d", dnskey.Algorithm)
	}

	privateData, err := os.ReadFile(privatePath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", privatePath, err)
	}
	switch dnskey.Algorithm {
	case ALG_ED448:
		return loadEd448(dnskey, string(privateData))
	case ALG_MLDSA44, ALG_MTLMLDSA44:
		return loadMLDSA(dnskey, string(privateData))
	}

	priv, err := dnskey.ReadPrivateKey(strings.NewReader(string(privateData)), privatePath)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("private key is not a crypto.Signer")
	}
	return &KeyPair{PrivateKey: signer, DNSKEY: dnskey}, nil
}

func loadEd448(dnskey *dns.DNSKEY, privateText string) (*KeyPair, error) {
	seed, err := parsePrivateKeyField(privateText)
	if err != nil {
		return nil, err
	}
	if len(seed) != ed448.SeedSize {
		return nil, fmt.Errorf("Ed448 seed length %d, want %d", len(seed), ed448.SeedSize)
	}
	priv := ed448.NewKeyFromSeed(seed)
	pub, err := base64.StdEncoding.DecodeString(dnskey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("DNSKEY public key: %w", err)
	}
	if string(pub) != string(priv.Public().(ed448.PublicKey)) {
		return nil, fmt.Errorf("Ed448 DNSKEY does not match private key")
	}
	return &KeyPair{DNSKEY: dnskey, ed448Priv: priv, PrivateKey: ed448Signer{priv}}, nil
}

func loadMLDSA(dnskey *dns.DNSKEY, privateText string) (*KeyPair, error) {
	seed, err := parsePrivateKeyField(privateText)
	if err != nil {
		return nil, err
	}
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
	if err != nil {
		return nil, fmt.Errorf("ML-DSA private key: %w", err)
	}
	pub, err := base64.StdEncoding.DecodeString(dnskey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("DNSKEY public key: %w", err)
	}
	if string(pub) != string(priv.PublicKey().Bytes()) {
		return nil, fmt.Errorf("ML-DSA DNSKEY does not match private key")
	}
	return &KeyPair{DNSKEY: dnskey, mldsaPriv: priv, PrivateKey: priv}, nil
}

func parsePrivateKeyField(text string) ([]byte, error) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "PrivateKey:") {
			raw := strings.TrimSpace(strings.TrimPrefix(line, "PrivateKey:"))
			seed, err := base64.StdEncoding.DecodeString(raw)
			if err != nil {
				return nil, fmt.Errorf("PrivateKey base64: %w", err)
			}
			return seed, nil
		}
	}
	return nil, fmt.Errorf("PrivateKey field not found")
}

// SupportedAlgorithm reports whether alg can be generated, loaded, and used to sign.
func SupportedAlgorithm(alg uint8) bool {
	switch alg {
	case ALG_RSASHA256, ALG_RSASHA512, ALG_ECDSAP256SHA256, ALG_ECDSAP384SHA384, ALG_ED25519, ALG_ED448, ALG_MLDSA44, ALG_MTLMLDSA44:
		return true
	default:
		return false
	}
}

// AlgorithmName returns a short name for logs and key generation output.
func AlgorithmName(alg uint8) string {
	if name := dns.AlgorithmToString[alg]; name != "" {
		return name
	}
	switch alg {
	case ALG_MLDSA44:
		return "MLDSA44"
	case ALG_MTLMLDSA44:
		return "MTLMLDSA44"
	default:
		return fmt.Sprintf("ALG%d", alg)
	}
}

// DSFromDNSKEY returns the SHA-256 DS for a DNSKEY.
// The digest is SHA-256(canonical owner | DNSKEY RDATA), matching RFC 4034.
func DSFromDNSKEY(k *dns.DNSKEY) *dns.DS {
	if k == nil {
		return nil
	}
	return k.ToDS(dns.SHA256)
}

type ed448Signer struct {
	priv ed448.PrivateKey
}

func (s ed448Signer) Public() crypto.PublicKey {
	return s.priv.Public()
}

func (s ed448Signer) Sign(_ io.Reader, message []byte, _ crypto.SignerOpts) ([]byte, error) {
	return ed448.Sign(s.priv, message, ""), nil
}
