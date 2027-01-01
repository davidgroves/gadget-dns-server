package dnssec

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"fmt"
	"math/bits"

	"github.com/miekg/dns"
)

// MTL wire constants from draft-kaizer-dnsop-ml-dsa-mtl-dnssec-07.
const (
	mtlHashLen       = 16
	mtlSIDLen        = 32
	mtlRandomizerLen = 16
	mtlMLDSASigLen   = 2420
	// SigTagOption is the EDNS option that carries SID || right.
	SigTagOption = 65050
	sigTagLen    = mtlSIDLen + 8
)

type mtlHash [mtlHashLen]byte

type mtlRung struct {
	left, right uint64
	hash        mtlHash
}

type mtlLadder struct {
	flags uint16
	sid   [mtlSIDLen]byte
	rungs []mtlRung
}

type mtlCondensed struct {
	flags      uint16
	sid        [mtlSIDLen]byte
	randomizer [mtlRandomizerLen]byte
	leaf       uint64
	rungLeft   uint64
	rungRight  uint64
	siblings   []mtlHash
}

type mtlNodeSet struct {
	sid         [mtlSIDLen]byte
	count       uint64
	hashes      map[[2]uint64]mtlHash
	randomizers [][mtlRandomizerLen]byte
}

func cshake128(custom, data []byte) mtlHash {
	h := sha3.NewCSHAKE128(nil, custom)
	_, _ = h.Write(data)
	var out mtlHash
	_, _ = h.Read(out[:])
	return out
}

func hashLeaf(sid [mtlSIDLen]byte, randomizer [mtlRandomizerLen]byte, leaf uint64, msg []byte) mtlHash {
	buf := make([]byte, 0, mtlSIDLen+mtlRandomizerLen+8+1+len(msg))
	buf = append(buf, sid[:]...)
	buf = append(buf, randomizer[:]...)
	var idx [8]byte
	binary.BigEndian.PutUint64(idx[:], leaf)
	buf = append(buf, idx[:]...)
	buf = append(buf, 0) // len(ctx_msg) == 0
	buf = append(buf, msg...)
	return cshake128([]byte("MTLLEAF"), buf)
}

func hashInt(sid [mtlSIDLen]byte, left, right uint64, hl, hr mtlHash) mtlHash {
	buf := make([]byte, 0, mtlSIDLen+16+2*mtlHashLen)
	buf = append(buf, sid[:]...)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], left)
	buf = append(buf, b[:]...)
	binary.BigEndian.PutUint64(b[:], right)
	buf = append(buf, b[:]...)
	buf = append(buf, hl[:]...)
	buf = append(buf, hr[:]...)
	return cshake128([]byte("MTLINT"), buf)
}

func (l mtlLadder) bytes() []byte {
	out := make([]byte, 0, 2+mtlSIDLen+2+len(l.rungs)*32)
	out = binary.BigEndian.AppendUint16(out, l.flags)
	out = append(out, l.sid[:]...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(l.rungs)))
	for _, r := range l.rungs {
		out = binary.BigEndian.AppendUint64(out, r.left)
		out = binary.BigEndian.AppendUint64(out, r.right)
		out = append(out, r.hash[:]...)
	}
	return out
}

func parseLadder(buf []byte) (mtlLadder, int, error) {
	if len(buf) < 2+mtlSIDLen+2 {
		return mtlLadder{}, 0, fmt.Errorf("signed ladder too short")
	}
	flags := binary.BigEndian.Uint16(buf[0:2])
	if flags != 0 {
		return mtlLadder{}, 0, fmt.Errorf("ladder flags must be 0")
	}
	var sid [mtlSIDLen]byte
	copy(sid[:], buf[2:2+mtlSIDLen])
	off := 2 + mtlSIDLen
	count := int(binary.BigEndian.Uint16(buf[off : off+2]))
	off += 2
	if count < 1 {
		return mtlLadder{}, 0, fmt.Errorf("ladder must have at least one rung")
	}
	if len(buf) < off+count*32 {
		return mtlLadder{}, 0, fmt.Errorf("ladder truncated")
	}
	rungs := make([]mtlRung, 0, count)
	for i := 0; i < count; i++ {
		left := binary.BigEndian.Uint64(buf[off : off+8])
		right := binary.BigEndian.Uint64(buf[off+8 : off+16])
		if right < left {
			return mtlLadder{}, 0, fmt.Errorf("rung right < left")
		}
		width := right - left + 1
		if width&(width-1) != 0 || left%width != 0 {
			return mtlLadder{}, 0, fmt.Errorf("rung is not an aligned power of two")
		}
		var hash mtlHash
		copy(hash[:], buf[off+16:off+32])
		rungs = append(rungs, mtlRung{left: left, right: right, hash: hash})
		off += 32
	}
	return mtlLadder{flags: flags, sid: sid, rungs: rungs}, off, nil
}

func (c mtlCondensed) bytes() []byte {
	out := make([]byte, 0, 76+len(c.siblings)*mtlHashLen)
	out = binary.BigEndian.AppendUint16(out, c.flags)
	out = append(out, c.sid[:]...)
	out = append(out, c.randomizer[:]...)
	out = binary.BigEndian.AppendUint64(out, c.leaf)
	out = binary.BigEndian.AppendUint64(out, c.rungLeft)
	out = binary.BigEndian.AppendUint64(out, c.rungRight)
	out = binary.BigEndian.AppendUint16(out, uint16(len(c.siblings)))
	for _, s := range c.siblings {
		out = append(out, s[:]...)
	}
	return out
}

func parseCondensed(buf []byte) (mtlCondensed, int, error) {
	const min = 2 + mtlSIDLen + mtlRandomizerLen + 24 + 2
	if len(buf) < min {
		return mtlCondensed{}, 0, fmt.Errorf("condensed signature too short")
	}
	flags := binary.BigEndian.Uint16(buf[0:2])
	if flags != 0 {
		return mtlCondensed{}, 0, fmt.Errorf("condensed flags must be 0")
	}
	var c mtlCondensed
	c.flags = flags
	copy(c.sid[:], buf[2:2+mtlSIDLen])
	off := 2 + mtlSIDLen
	copy(c.randomizer[:], buf[off:off+mtlRandomizerLen])
	off += mtlRandomizerLen
	c.leaf = binary.BigEndian.Uint64(buf[off : off+8])
	c.rungLeft = binary.BigEndian.Uint64(buf[off+8 : off+16])
	c.rungRight = binary.BigEndian.Uint64(buf[off+16 : off+24])
	off += 24
	sibCount := int(binary.BigEndian.Uint16(buf[off : off+2]))
	off += 2
	if len(buf) < off+sibCount*mtlHashLen {
		return mtlCondensed{}, 0, fmt.Errorf("condensed siblings truncated")
	}
	if c.rungRight < c.rungLeft {
		return mtlCondensed{}, 0, fmt.Errorf("rung right < left")
	}
	width := c.rungRight - c.rungLeft + 1
	if width&(width-1) != 0 || c.rungLeft%width != 0 {
		return mtlCondensed{}, 0, fmt.Errorf("target rung is not an aligned power of two")
	}
	if sibCount != bits.TrailingZeros64(width) {
		return mtlCondensed{}, 0, fmt.Errorf("sibling count does not match rung width")
	}
	if c.leaf < c.rungLeft || c.leaf > c.rungRight {
		return mtlCondensed{}, 0, fmt.Errorf("leaf index outside target rung")
	}
	c.siblings = make([]mtlHash, 0, sibCount)
	for i := 0; i < sibCount; i++ {
		var h mtlHash
		copy(h[:], buf[off:off+mtlHashLen])
		c.siblings = append(c.siblings, h)
		off += mtlHashLen
	}
	return c, off, nil
}

func newNodeSet(sid [mtlSIDLen]byte) *mtlNodeSet {
	return &mtlNodeSet{sid: sid, hashes: make(map[[2]uint64]mtlHash)}
}

func (n *mtlNodeSet) append(msg []byte, randomizer [mtlRandomizerLen]byte) uint64 {
	index := n.count
	leaf := hashLeaf(n.sid, randomizer, index, msg)
	n.hashes[[2]uint64{index, index}] = leaf
	n.randomizers = append(n.randomizers, randomizer)
	n.count++
	for i := uint32(1); ((index + 1) & ((1 << i) - 1)) == 0; i++ {
		if i >= 64 {
			break
		}
		left := index + 1 - (1 << i)
		mid := index + 1 - (1 << (i - 1))
		hl := n.hashes[[2]uint64{left, mid - 1}]
		hr := n.hashes[[2]uint64{mid, index}]
		n.hashes[[2]uint64{left, index}] = hashInt(n.sid, left, index, hl, hr)
	}
	return index
}

func (n *mtlNodeSet) ladder() mtlLadder {
	var rungs []mtlRung
	if n.count == 0 {
		return mtlLadder{sid: n.sid, rungs: rungs}
	}
	left := uint64(0)
	msb := 63 - bits.LeadingZeros64(n.count)
	for bit := msb; bit >= 0; bit-- {
		size := uint64(1) << bit
		if n.count&size != 0 {
			right := left + size - 1
			rungs = append(rungs, mtlRung{left: left, right: right, hash: n.hashes[[2]uint64{left, right}]})
			left = right + 1
		}
	}
	return mtlLadder{sid: n.sid, rungs: rungs}
}

func coveringRung(count, leaf uint64) (uint64, uint64) {
	left := uint64(0)
	if count == 0 {
		return leaf, leaf
	}
	msb := 63 - bits.LeadingZeros64(count)
	for bit := msb; bit >= 0; bit-- {
		size := uint64(1) << bit
		if count&size != 0 {
			right := left + size - 1
			if leaf <= right {
				return left, right
			}
			left = right + 1
		}
	}
	return leaf, leaf
}

func (n *mtlNodeSet) authPath(leaf uint64) (mtlCondensed, error) {
	if leaf >= n.count {
		return mtlCondensed{}, fmt.Errorf("leaf out of range")
	}
	rungLeft, rungRight := coveringRung(n.count, leaf)
	height := bits.TrailingZeros64(rungRight - rungLeft + 1)
	siblings := make([]mtlHash, 0, height)
	for i := 0; i < height; i++ {
		span := uint64(1) << i
		base := leaf &^ (span - 1)
		var sl, sr uint64
		if leaf&span != 0 {
			sl, sr = base-span, base-1
		} else {
			sl, sr = base+span, base+2*span-1
		}
		h, ok := n.hashes[[2]uint64{sl, sr}]
		if !ok {
			return mtlCondensed{}, fmt.Errorf("missing sibling")
		}
		siblings = append(siblings, h)
	}
	return mtlCondensed{
		sid:        n.sid,
		randomizer: n.randomizers[leaf],
		leaf:       leaf,
		rungLeft:   rungLeft,
		rungRight:  rungRight,
		siblings:   siblings,
	}, nil
}

func foldPath(sid [mtlSIDLen]byte, condensed mtlCondensed, msg []byte) (mtlHash, error) {
	target := hashLeaf(sid, condensed.randomizer, condensed.leaf, msg)
	leaf := condensed.leaf
	if len(condensed.siblings) == 0 {
		if condensed.rungLeft != leaf || condensed.rungRight != leaf {
			return mtlHash{}, fmt.Errorf("empty path must target a singleton rung")
		}
		return target, nil
	}
	for i, sib := range condensed.siblings {
		level := uint32(i + 1)
		span := uint64(1) << level
		left := leaf &^ (span - 1)
		right := left + span - 1
		mid := left + (1 << (level - 1))
		if leaf < mid {
			target = hashInt(sid, left, right, target, sib)
		} else {
			target = hashInt(sid, left, right, sib, target)
		}
		leaf = left
		if left == condensed.rungLeft && right == condensed.rungRight {
			return target, nil
		}
	}
	return mtlHash{}, fmt.Errorf("authentication path did not reach target rung")
}

type parsedMTL struct {
	condensed    mtlCondensed
	condensedLen int
	ladder       *mtlLadder
	ladderBytes  []byte
	mldsaSig     []byte
}

func parseMTLSignature(signature []byte) (parsedMTL, error) {
	if len(signature) == 0 {
		return parsedMTL{}, fmt.Errorf("empty MTL signature")
	}
	condensed, cOff, err := parseCondensed(signature)
	if err != nil {
		return parsedMTL{}, err
	}
	rest := signature[cOff:]
	if len(rest) == 0 {
		return parsedMTL{condensed: condensed, condensedLen: cOff}, nil
	}
	ladder, lOff, err := parseLadder(rest)
	if err != nil {
		return parsedMTL{}, err
	}
	if len(rest) < lOff+4 {
		return parsedMTL{}, fmt.Errorf("missing underlying signature length")
	}
	sigLen := int(binary.BigEndian.Uint32(rest[lOff : lOff+4]))
	if sigLen != mtlMLDSASigLen {
		return parsedMTL{}, fmt.Errorf("unexpected ML-DSA signature length %d", sigLen)
	}
	sigStart := lOff + 4
	if len(rest) != sigStart+sigLen {
		return parsedMTL{}, fmt.Errorf("trailing bytes after MTL signature")
	}
	return parsedMTL{
		condensed:    condensed,
		condensedLen: cOff,
		ladder:       &ladder,
		ladderBytes:  append([]byte(nil), rest[:lOff]...),
		mldsaSig:     append([]byte(nil), rest[sigStart:]...),
	}, nil
}

func verifyMTL(publicKey, msg, signature []byte) error {
	parsed, err := parseMTLSignature(signature)
	if err != nil {
		return err
	}
	if parsed.ladder == nil {
		return fmt.Errorf("MTL zone signature must include a signed ladder")
	}
	if parsed.condensed.sid != parsed.ladder.sid {
		return fmt.Errorf("SID mismatch between path and ladder")
	}
	var rung *mtlRung
	for i := range parsed.ladder.rungs {
		r := &parsed.ladder.rungs[i]
		if r.left == parsed.condensed.rungLeft && r.right == parsed.condensed.rungRight {
			rung = r
			break
		}
	}
	if rung == nil {
		return fmt.Errorf("target rung not present in ladder")
	}
	computed, err := foldPath(parsed.condensed.sid, parsed.condensed, msg)
	if err != nil {
		return err
	}
	if computed != rung.hash {
		return fmt.Errorf("authentication path does not match rung")
	}
	if string(parsed.ladder.bytes()) != string(parsed.ladderBytes) {
		return fmt.Errorf("signed ladder encoding mismatch")
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), publicKey)
	if err != nil {
		return err
	}
	return mldsa.Verify(pk, parsed.ladderBytes, parsed.mldsaSig, nil)
}

func signMTLBatch(kp *KeyPair, messages [][]byte) ([][]byte, error) {
	if len(messages) == 0 {
		return nil, fmt.Errorf("MTL sign requires at least one message")
	}
	if kp.mldsaPriv == nil {
		return nil, fmt.Errorf("missing MTL private key")
	}
	var sid [mtlSIDLen]byte
	if _, err := rand.Read(sid[:]); err != nil {
		return nil, err
	}
	ns := newNodeSet(sid)
	for _, msg := range messages {
		var randomizer [mtlRandomizerLen]byte
		if _, err := rand.Read(randomizer[:]); err != nil {
			return nil, err
		}
		ns.append(msg, randomizer)
	}
	ladder := ns.ladder()
	ladderBytes := ladder.bytes()
	mldsaSig, err := kp.mldsaPriv.Sign(nil, ladderBytes, nil)
	if err != nil {
		return nil, err
	}
	if len(mldsaSig) != mtlMLDSASigLen {
		return nil, fmt.Errorf("unexpected ML-DSA signature length %d", len(mldsaSig))
	}
	signed := append(append([]byte(nil), ladderBytes...), 0, 0, 0, 0)
	binary.BigEndian.PutUint32(signed[len(ladderBytes):], mtlMLDSASigLen)
	signed = append(signed, mldsaSig...)

	out := make([][]byte, len(messages))
	for i := range messages {
		condensed, err := ns.authPath(uint64(i))
		if err != nil {
			return nil, err
		}
		sig := append(condensed.bytes(), signed...)
		out[i] = sig
	}
	return out, nil
}

// MTLCondensed returns the condensed prefix of a full algorithm 19 signature.
func MTLCondensed(signature []byte) ([]byte, error) {
	parsed, err := parseMTLSignature(signature)
	if err != nil {
		return nil, err
	}
	return signature[:parsed.condensedLen], nil
}

// MTLSigTag returns SID || last-rung right for a full algorithm 19 signature.
func MTLSigTag(signature []byte) ([]byte, error) {
	parsed, err := parseMTLSignature(signature)
	if err != nil {
		return nil, err
	}
	if parsed.ladder == nil || len(parsed.ladder.rungs) == 0 {
		return nil, fmt.Errorf("full MTL signature required")
	}
	last := parsed.ladder.rungs[len(parsed.ladder.rungs)-1]
	tag := make([]byte, sigTagLen)
	copy(tag, parsed.ladder.sid[:])
	binary.BigEndian.PutUint64(tag[mtlSIDLen:], last.right)
	return tag, nil
}

// SigTagFromRequest returns the EDNS SigTag option, if present and well formed.
func SigTagFromRequest(req *dns.Msg) []byte {
	if req == nil {
		return nil
	}
	opt := req.IsEdns0()
	if opt == nil {
		return nil
	}
	for _, option := range opt.Option {
		local, ok := option.(*dns.EDNS0_LOCAL)
		if !ok || local.Code != SigTagOption {
			continue
		}
		if len(local.Data) != sigTagLen {
			return nil
		}
		return append([]byte(nil), local.Data...)
	}
	return nil
}
