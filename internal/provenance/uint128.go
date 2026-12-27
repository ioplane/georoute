package provenance

import (
	"cmp"
	"encoding/binary"
	"math/bits"
	"net/netip"
)

const (
	ipv4BitLen    = 32
	ipv6BitLen    = 128
	halfWordBytes = 8
	wordBitLen    = 64
	ipv4MaxLo     = uint64(0xffffffff)
)

// u128 represents an exact unsigned 128-bit IP address coordinate.
// For IPv4 addresses hi is 0 and lo holds the 32-bit big-endian value.
type u128 struct {
	hi uint64
	lo uint64
}

func (a u128) compare(b u128) int {
	if c := cmp.Compare(a.hi, b.hi); c != 0 {
		return c
	}

	return cmp.Compare(a.lo, b.lo)
}

func (a u128) less(b u128) bool {
	return a.compare(b) < 0
}

func (a u128) isMax(is4 bool) bool {
	if is4 {
		return a.hi == 0 && a.lo == ipv4MaxLo
	}

	return a.hi == ^uint64(0) && a.lo == ^uint64(0)
}

func (a u128) addOne() u128 {
	lo, carry := bits.Add64(a.lo, 1, 0)

	return u128{hi: a.hi + carry, lo: lo}
}

func (a u128) subOne() u128 {
	lo, borrow := bits.Sub64(a.lo, 1, 0)

	return u128{hi: a.hi - borrow, lo: lo}
}

func addrToU128(addr netip.Addr) u128 {
	if addr.Is4() {
		b := addr.As4()

		return u128{lo: uint64(binary.BigEndian.Uint32(b[:]))}
	}
	b := addr.As16()

	return u128{
		hi: binary.BigEndian.Uint64(b[:halfWordBytes]),
		lo: binary.BigEndian.Uint64(b[halfWordBytes:]),
	}
}

func u128ToAddr(v u128, is4 bool) netip.Addr {
	if is4 {
		var b [4]byte
		//nolint:gosec // IPv4 u128 coordinates are bounded to 0..0xffffffff.
		binary.BigEndian.PutUint32(b[:], uint32(v.lo))

		return netip.AddrFrom4(b)
	}
	var b [16]byte
	binary.BigEndian.PutUint64(b[:halfWordBytes], v.hi)
	binary.BigEndian.PutUint64(b[halfWordBytes:], v.lo)

	return netip.AddrFrom16(b)
}

func prefixBounds(p netip.Prefix) (u128, u128) {
	masked := p.Masked()
	start := addrToU128(masked.Addr())
	if masked.Addr().Is4() {
		shift := min(max(0, masked.Bits()), ipv4BitLen)
		var hostMask uint64
		if shift < ipv4BitLen {
			hostMask = uint64(^uint32(0) >> shift)
		}

		return start, u128{lo: start.lo | hostMask}
	}

	bitLen := min(max(0, masked.Bits()), ipv6BitLen)
	var hiMask, loMask uint64
	if bitLen < wordBitLen {
		hiMask = ^uint64(0) >> bitLen
		loMask = ^uint64(0)
	} else if bitLen < ipv6BitLen {
		loMask = ^uint64(0) >> (bitLen - wordBitLen)
	}

	return start, u128{hi: start.hi | hiMask, lo: start.lo | loMask}
}

// RangeToCIDRs decomposes an inclusive [start, end] IPv4 or IPv6 range into its
// unique minimal covering list of CIDR prefixes.
func RangeToCIDRs(start, end netip.Addr) []netip.Prefix {
	if !start.IsValid() || !end.IsValid() || start.Is4In6() || end.Is4In6() ||
		start.Is4() != end.Is4() || start.Compare(end) > 0 {
		return nil
	}
	is4 := start.Is4()

	return u128RangeToCIDRs(addrToU128(start), addrToU128(end), is4)
}

// ClipShard intersects a validated prefix with internal inclusive sweep coordinates.
// A computed endpoint may fall inside the IPv4-mapped region of IPv6.
func ClipShard(p netip.Prefix, lo, hi netip.Addr) []netip.Prefix {
	start, end := prefixBounds(p)
	if lower := addrToU128(lo); start.less(lower) {
		start = lower
	}
	if hi.IsValid() {
		if upper := addrToU128(hi); upper.less(end) {
			end = upper
		}
	}

	return u128RangeToCIDRs(start, end, p.Addr().Is4())
}

func u128RangeToCIDRs(cur, end u128, is4 bool) []netip.Prefix {
	totalBits := ipv6BitLen
	if is4 {
		totalBits = ipv4BitLen
	}
	var out []netip.Prefix
	for cur.compare(end) <= 0 {
		tz := trailingZeroCount(cur, is4)
		maxSpanBits := maxFittingBlockBits(cur, end, tz, is4)
		prefixLen := totalBits - maxSpanBits
		p := netip.PrefixFrom(u128ToAddr(cur, is4), prefixLen).Masked()
		out = append(out, p)

		_, pEnd := prefixBounds(p)
		if pEnd.compare(end) >= 0 || pEnd.isMax(is4) {
			break
		}
		cur = pEnd.addOne()
	}

	return out
}

func trailingZeroCount(v u128, is4 bool) int {
	if is4 {
		if v.lo == 0 {
			return ipv4BitLen
		}

		return min(bits.TrailingZeros64(v.lo), ipv4BitLen)
	}
	if v.lo != 0 {
		return bits.TrailingZeros64(v.lo)
	}
	if v.hi != 0 {
		return wordBitLen + bits.TrailingZeros64(v.hi)
	}

	return ipv6BitLen
}

func maxFittingBlockBits(cur, end u128, tz int, is4 bool) int {
	diffLo, borrow := bits.Sub64(end.lo, cur.lo, 0)
	diffHi := end.hi - cur.hi - borrow

	return min(tz, log2SpanPlusOne(diffHi, diffLo, is4))
}

// log2SpanPlusOne computes floor(log2((diffHi:diffLo) + 1)).
func log2SpanPlusOne(diffHi, diffLo uint64, is4 bool) int {
	if diffHi == 0 {
		switch {
		case is4 && diffLo == ipv4MaxLo:
			return ipv4BitLen
		case diffLo == ^uint64(0):
			return wordBitLen
		default:
			return wordBitLen - 1 - bits.LeadingZeros64(diffLo+1)
		}
	}
	if diffHi == ^uint64(0) && diffLo == ^uint64(0) {
		return ipv6BitLen
	}
	incLo, carry := bits.Add64(diffLo, 1, 0)
	incHi := diffHi + carry
	if incHi != 0 {
		return wordBitLen + (wordBitLen - 1 - bits.LeadingZeros64(incHi))
	}

	return wordBitLen - 1 - bits.LeadingZeros64(incLo)
}
