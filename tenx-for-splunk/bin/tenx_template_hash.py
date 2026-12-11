"""
The template hash the Receiver writes in each template record, computed from the template text.

The engine hashes a template's characters (UTF-16, little-endian) with FarmHash's na variant,
64 bits (LongHashFunction.farmNa() of zero-allocation-hashing, HashEncoder.hash), and writes the
signed result in base 84 with the JSON-safe alphabet below, a leading '-' marking a negative
value (FastJsonSafeBase.encodeToChars). Consume KV stores a template only when its text gives
its hash (tenx_dml_to_kv.py).
"""

import struct

_MASK = (1 << 64) - 1
_K0 = 0xc3a5c85c97cb3127
_K1 = 0xb492b66fbe98f273
_K2 = 0x9ae16a3b2f90404f

ALPHABET = " !#$&*+./0123456789:;<>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_abcdefghijklmnopqrstuvwxyz{|}"


def _rot(v, s):
	return ((v >> s) | (v << (64 - s))) & _MASK


def _f64(b, i):
	return struct.unpack_from('<Q', b, i)[0]


def _f32(b, i):
	return struct.unpack_from('<I', b, i)[0]


def _shift_mix(v):
	return v ^ (v >> 47)


def _len16(u, v, mul):
	a = ((u ^ v) * mul) & _MASK
	a ^= a >> 47
	b = ((v ^ a) * mul) & _MASK
	b ^= b >> 47
	return (b * mul) & _MASK


def _len0to16(s, n):
	if n >= 8:
		mul = (_K2 + n * 2) & _MASK
		a = (_f64(s, 0) + _K2) & _MASK
		b = _f64(s, n - 8)
		c = (_rot(b, 37) * mul + a) & _MASK
		d = ((_rot(a, 25) + b) * mul) & _MASK
		return _len16(c, d, mul)
	if n >= 4:
		mul = (_K2 + n * 2) & _MASK
		return _len16((n + (_f32(s, 0) << 3)) & _MASK, _f32(s, n - 4), mul)
	if n > 0:
		y = (s[0] + (s[n >> 1] << 8)) & _MASK
		z = (n + (s[n - 1] << 2)) & _MASK
		return (_shift_mix(((y * _K2) & _MASK) ^ ((z * _K0) & _MASK)) * _K2) & _MASK
	return _K2


def _len17to32(s, n):
	mul = (_K2 + n * 2) & _MASK
	a = (_f64(s, 0) * _K1) & _MASK
	b = _f64(s, 8)
	c = (_f64(s, n - 8) * mul) & _MASK
	d = (_f64(s, n - 16) * _K2) & _MASK
	return _len16((_rot((a + b) & _MASK, 43) + _rot(c, 30) + d) & _MASK, (a + _rot((b + _K2) & _MASK, 18) + c) & _MASK, mul)


def _len33to64(s, n):
	mul = (_K2 + n * 2) & _MASK
	a = (_f64(s, 0) * _K2) & _MASK
	b = _f64(s, 8)
	c = (_f64(s, n - 8) * mul) & _MASK
	d = (_f64(s, n - 16) * _K2) & _MASK
	y = (_rot((a + b) & _MASK, 43) + _rot(c, 30) + d) & _MASK
	z = _len16(y, (a + _rot((b + _K2) & _MASK, 18) + c) & _MASK, mul)
	e = (_f64(s, 16) * mul) & _MASK
	f = _f64(s, 24)
	g = ((y + _f64(s, n - 32)) * mul) & _MASK
	h = ((z + _f64(s, n - 24)) * mul) & _MASK
	return _len16((_rot((e + f) & _MASK, 43) + _rot(g, 30) + h) & _MASK, (e + _rot((f + a) & _MASK, 18) + g) & _MASK, mul)


def _weak32(s, i, a, b):
	w, x, y, z = _f64(s, i), _f64(s, i + 8), _f64(s, i + 16), _f64(s, i + 24)
	a = (a + w) & _MASK
	b = _rot((b + a + z) & _MASK, 21)
	c = a
	a = (a + x + y) & _MASK
	b = (b + _rot(a, 44)) & _MASK
	return (a + z) & _MASK, (b + c) & _MASK


def farmhash_na(s):
	"""FarmHash na Hash64 of the bytes s, as an unsigned 64-bit integer."""
	n = len(s)
	if n <= 16:
		return _len0to16(s, n)
	if n <= 32:
		return _len17to32(s, n)
	if n <= 64:
		return _len33to64(s, n)

	seed = 81
	x = seed
	y = (seed * _K1 + 113) & _MASK
	z = (_shift_mix((y * _K2 + 113) & _MASK) * _K2) & _MASK
	v0 = v1 = w0 = w1 = 0
	x = (x * _K2 + _f64(s, 0)) & _MASK
	i = 0
	end = ((n - 1) // 64) * 64
	last64 = end + ((n - 1) & 63) - 63
	while True:
		x = (_rot((x + y + v0 + _f64(s, i + 8)) & _MASK, 37) * _K1) & _MASK
		y = (_rot((y + v1 + _f64(s, i + 48)) & _MASK, 42) * _K1) & _MASK
		x ^= w1
		y = (y + v0 + _f64(s, i + 40)) & _MASK
		z = (_rot((z + w0) & _MASK, 33) * _K1) & _MASK
		v0, v1 = _weak32(s, i, (v1 * _K1) & _MASK, (x + w0) & _MASK)
		w0, w1 = _weak32(s, i + 32, (z + w1) & _MASK, (y + _f64(s, i + 16)) & _MASK)
		z, x = x, z
		i += 64
		if i == end:
			break

	mul = (_K1 + ((z & 0xff) << 1)) & _MASK
	i = last64
	w0 = (w0 + ((n - 1) & 63)) & _MASK
	v0 = (v0 + w0) & _MASK
	w0 = (w0 + v0) & _MASK
	x = (_rot((x + y + v0 + _f64(s, i + 8)) & _MASK, 37) * mul) & _MASK
	y = (_rot((y + v1 + _f64(s, i + 48)) & _MASK, 42) * mul) & _MASK
	x ^= (w1 * 9) & _MASK
	y = (y + v0 * 9 + _f64(s, i + 40)) & _MASK
	z = (_rot((z + w0) & _MASK, 33) * mul) & _MASK
	v0, v1 = _weak32(s, i, (v1 * mul) & _MASK, (x + w0) & _MASK)
	w0, w1 = _weak32(s, i + 32, (z + w1) & _MASK, (y + _f64(s, i + 16)) & _MASK)
	z, x = x, z
	return _len16((_len16(v0, w0, mul) + _shift_mix(y) * _K0 + z) & _MASK, (_len16(v1, w1, mul) + x) & _MASK, mul)


def encode(value):
	"""A signed 64-bit value in the engine's base-84 text: '-' and the digits of its magnitude."""
	signed = value - (1 << 64) if value >= 1 << 63 else value
	magnitude = -signed if signed < 0 else signed
	digits = []
	while True:
		digits.append(ALPHABET[magnitude % len(ALPHABET)])
		magnitude //= len(ALPHABET)
		if not magnitude:
			break
	return ('-' if signed < 0 else '') + ''.join(reversed(digits))


def template_hash(text):
	"""The template hash the engine writes for this template text."""
	return encode(farmhash_na(text.encode('utf-16-le', 'surrogatepass')))


def matches(record_hash, text):
	"""
	Whether text gives record_hash. Surrounding white space is not compared: the store keys a
	template on its trimmed hash (tenx_kv_intf.kv_key), and the alphabet's first digit is a space.
	"""
	if not isinstance(record_hash, str) or not isinstance(text, str):
		return False
	return template_hash(text).strip() == record_hash.strip()
