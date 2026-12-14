package mozilla

// Multi-level cascading Bloom filter, a faithful port of mozilla/rust-cascade
// (the crate behind Firefox's add-on blocklist attachments). Keys are the
// plain bytes of "<addon-id>:<version>". Semantics: exact for keys known at
// generation time, tiny false-positive chance for unknown keys.

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/bits"
)

const (
	hashMurmur3   = 1
	hashSha256l32 = 2
	hashSha256    = 3
)

type bloomLayer struct {
	size       uint32 // bits
	nHashFuncs uint32
	data       []byte
}

type cascade struct {
	filters  []bloomLayer
	salt     []byte
	alg      byte
	inverted bool
}

// parseCascade decodes the MLBF attachment.
func parseCascade(b []byte) (*cascade, error) {
	if len(b) == 0 {
		return nil, nil
	}
	off := 0
	if len(b) < 2 {
		return nil, fmt.Errorf("mozilla: truncated cascade")
	}
	version := binary.LittleEndian.Uint16(b[0:2])
	off = 2
	if version > 2 {
		return nil, fmt.Errorf("mozilla: unknown cascade version %d", version)
	}
	c := &cascade{}
	if version == 2 {
		if off+2 > len(b) {
			return nil, fmt.Errorf("mozilla: truncated cascade header")
		}
		c.inverted = b[off] != 0
		off++
		saltLen := int(b[off])
		off++
		if saltLen > 0 {
			if off+saltLen > len(b) {
				return nil, fmt.Errorf("mozilla: truncated salt")
			}
			c.salt = b[off : off+saltLen]
			off += saltLen
		}
	}
	for off < len(b) {
		if off+10 > len(b) {
			return nil, fmt.Errorf("mozilla: truncated layer header")
		}
		alg := b[off]
		off++
		if alg < hashMurmur3 || alg > hashSha256 {
			return nil, fmt.Errorf("mozilla: unknown hash algorithm %d", alg)
		}
		size := binary.LittleEndian.Uint32(b[off : off+4])
		nh := binary.LittleEndian.Uint32(b[off+4 : off+8])
		layer := b[off+8]
		off += 9
		dataLen := int(size+7) / 8
		if off+dataLen > len(b) {
			return nil, fmt.Errorf("mozilla: truncated layer data")
		}
		if layer != uint8(len(c.filters))+1 {
			return nil, fmt.Errorf("mozilla: irregular layer numbering")
		}
		if len(c.filters) == 0 {
			c.alg = alg
		} else if c.alg != alg {
			return nil, fmt.Errorf("mozilla: inconsistent hash algorithms")
		}
		c.filters = append(c.filters, bloomLayer{size: size, nHashFuncs: nh, data: b[off : off+dataLen]})
		off += dataLen
	}
	if len(c.filters) == 0 {
		return nil, fmt.Errorf("mozilla: cascade with no layers")
	}
	return c, nil
}

// indexGen is the per-query pseudorandom function table H_ij.
type indexGen struct {
	alg        byte
	key        []byte
	counter    uint32
	depth      uint8
	state      [32]byte
	stateAvail uint8
}

func (g *indexGen) nextLayer() {
	if g.alg == hashSha256 {
		return // counter/state carry across layers
	}
	g.counter = 0
	g.depth++
}

func (g *indexGen) nextIndex(salt []byte, rangeMax uint32) int {
	switch g.alg {
	case hashMurmur3:
		seed := (g.counter << 16) + uint32(g.depth)
		g.counter++
		return int(murmur3x8632(g.key, seed) % rangeMax)
	case hashSha256l32:
		h := sha256.New()
		h.Write(salt)
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], g.counter)
		h.Write(b[:])
		h.Write([]byte{g.depth}) // depth is a u8 in the reference implementation
		h.Write(g.key)
		g.counter++
		return int(binary.LittleEndian.Uint32(h.Sum(nil)[:4]) % rangeMax)
	default: // hashSha256, a SHA256 CTR stream
		bytesNeeded := (bits.TrailingZeros32(nextPow2(rangeMax)) + 7) / 8
		var indexArr [4]byte
		for i := 0; i < bytesNeeded; i++ {
			if g.stateAvail == 0 {
				h := sha256.New()
				var b [4]byte
				binary.LittleEndian.PutUint32(b[:], g.counter)
				h.Write(b[:])
				h.Write(salt)
				h.Write(g.key)
				copy(g.state[:], h.Sum(nil))
				g.stateAvail = uint8(len(g.state))
				g.counter++
			}
			indexArr[i] = g.state[uint8(len(g.state))-g.stateAvail]
			g.stateAvail--
		}
		return int(binary.LittleEndian.Uint32(indexArr[:]) % rangeMax)
	}
}

func nextPow2(v uint32) uint32 {
	if v <= 1 {
		return 1
	}
	return 1 << bits.Len32(v-1)
}

// has queries the cascade.
func (c *cascade) has(entry []byte) bool {
	g := indexGen{alg: c.alg, key: entry, depth: 1}
	rv := false
	for i := range c.filters {
		f := &c.filters[i]
		if layerHas(f, &g, c.salt) {
			rv = !rv
			g.nextLayer()
		} else {
			break
		}
	}
	if c.inverted {
		rv = !rv
	}
	return rv
}

func layerHas(f *bloomLayer, g *indexGen, salt []byte) bool {
	for i := uint32(0); i < f.nHashFuncs; i++ {
		bit := g.nextIndex(salt, f.size)
		if f.data[bit/8]&(1<<(bit%8)) == 0 {
			return false
		}
	}
	return true
}

// murmur3x8632 is MurmurHash3 x86 32-bit, the variant the cascade uses.
func murmur3x8632(data []byte, seed uint32) uint32 {
	const c1, c2 = 0xcc9e2d51, 0x1b873593
	h := seed
	n := len(data) / 4 * 4
	for i := 0; i < n; i += 4 {
		k := uint32(data[i]) | uint32(data[i+1])<<8 | uint32(data[i+2])<<16 | uint32(data[i+3])<<24
		k *= c1
		k = k<<15 | k>>17
		k *= c2
		h ^= k
		h = h<<13 | h>>19
		h = h*5 + 0xe6546b64
	}
	var k uint32
	switch tail := data[n:]; len(tail) {
	case 3:
		k ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k ^= uint32(tail[0])
		k *= c1
		k = k<<15 | k>>17
		k *= c2
		h ^= k
	}
	h ^= uint32(len(data))
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	return h
}
