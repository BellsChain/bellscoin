#!/usr/bin/env python3
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Test-only implementation of ML-KEM-512 (FIPS 203)

Written from the text of the standard, apart from the C code the node uses, so that a test peer
that completes a key exchange with a node checks both. It is slow and not constant time.
"""
import hashlib
import os
import unittest

N = 256
Q = 3329
K = 2
ETA1 = 3
ETA2 = 2
DU = 10
DV = 4

PUBLIC_KEY_BYTES = 384 * K + 32  # 800
SECRET_KEY_BYTES = 768 * K + 96  # 1632
CIPHERTEXT_BYTES = 32 * (DU * K + DV)  # 768
SHARED_SECRET_BYTES = 32


def _bitrev7(i):
    return int(f"{i:07b}"[::-1], 2)


ZETAS = [pow(17, _bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * _bitrev7(i) + 1, Q) for i in range(128)]


def _h(data):
    return hashlib.sha3_256(data).digest()


def _j(data):
    return hashlib.shake_256(data).digest(32)


def _g(data):
    digest = hashlib.sha3_512(data).digest()
    return digest[:32], digest[32:]


def _prf(eta, seed, counter):
    return hashlib.shake_256(seed + bytes([counter])).digest(64 * eta)


def _bits(data):
    return [(byte >> i) & 1 for byte in data for i in range(8)]


def _byte_encode(d, poly):
    """256 numbers of d bits each, least significant bit first"""
    value = 0
    for i, coefficient in enumerate(poly):
        value |= coefficient << (d * i)
    return value.to_bytes(32 * d, 'little')


def _byte_decode(d, data):
    value = int.from_bytes(data, 'little')
    mask = (1 << d) - 1
    return [(value >> (d * i)) & mask for i in range(N)]


def _compress(d, poly):
    return [((x << d) + Q // 2) // Q % (1 << d) for x in poly]


def _decompress(d, poly):
    return [(y * Q + (1 << (d - 1))) >> d for y in poly]


def _sample_ntt(seed):
    """A polynomial in the NTT domain from an XOF (Algorithm 7)"""
    stream = hashlib.shake_128(seed).digest(3 * 1024)
    poly = []
    pos = 0
    while len(poly) < N:
        assert pos + 3 <= len(stream)
        d1 = stream[pos] + 256 * (stream[pos + 1] % 16)
        d2 = (stream[pos + 1] // 16) + 16 * stream[pos + 2]
        pos += 3
        if d1 < Q:
            poly.append(d1)
        if d2 < Q and len(poly) < N:
            poly.append(d2)
    return poly


def _sample_cbd(eta, data):
    """A polynomial with small coefficients (Algorithm 8)"""
    bits = _bits(data)
    return [(sum(bits[2 * i * eta:2 * i * eta + eta]) - sum(bits[2 * i * eta + eta:2 * i * eta + 2 * eta])) % Q for i in range(N)]


def _ntt(poly):
    f = list(poly)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def _inv_ntt(poly):
    f = list(poly)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    return [x * 3303 % Q for x in f]


def _multiply_ntts(f, g):
    h = [0] * N
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _add(f, g):
    return [(a + b) % Q for a, b in zip(f, g)]


def _sub(f, g):
    return [(a - b) % Q for a, b in zip(f, g)]


def _matrix(rho):
    """A[i][j] in the NTT domain"""
    return [[_sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]


def _pke_keygen(d):
    rho, sigma = _g(d + bytes([K]))
    a = _matrix(rho)
    s = [_ntt(_sample_cbd(ETA1, _prf(ETA1, sigma, n))) for n in range(K)]
    e = [_ntt(_sample_cbd(ETA1, _prf(ETA1, sigma, K + n))) for n in range(K)]
    t = []
    for i in range(K):
        row = e[i]
        for j in range(K):
            row = _add(row, _multiply_ntts(a[i][j], s[j]))
        t.append(row)
    ek = b"".join(_byte_encode(12, poly) for poly in t) + rho
    dk = b"".join(_byte_encode(12, poly) for poly in s)
    return ek, dk


def _pke_encrypt(ek, m, r):
    t = [_byte_decode(12, ek[384 * i:384 * (i + 1)]) for i in range(K)]
    rho = ek[384 * K:]
    a = _matrix(rho)
    y = [_ntt(_sample_cbd(ETA1, _prf(ETA1, r, n))) for n in range(K)]
    e1 = [_sample_cbd(ETA2, _prf(ETA2, r, K + n)) for n in range(K)]
    e2 = _sample_cbd(ETA2, _prf(ETA2, r, 2 * K))
    u = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = _add(acc, _multiply_ntts(a[j][i], y[j]))  # the transposed matrix
        u.append(_add(_inv_ntt(acc), e1[i]))
    mu = _decompress(1, _byte_decode(1, m))
    acc = [0] * N
    for i in range(K):
        acc = _add(acc, _multiply_ntts(t[i], y[i]))
    v = _add(_add(_inv_ntt(acc), e2), mu)
    c1 = b"".join(_byte_encode(DU, _compress(DU, poly)) for poly in u)
    c2 = _byte_encode(DV, _compress(DV, v))
    return c1 + c2


def _pke_decrypt(dk, c):
    u = [_decompress(DU, _byte_decode(DU, c[32 * DU * i:32 * DU * (i + 1)])) for i in range(K)]
    v = _decompress(DV, _byte_decode(DV, c[32 * DU * K:]))
    s = [_byte_decode(12, dk[384 * i:384 * (i + 1)]) for i in range(K)]
    acc = [0] * N
    for i in range(K):
        acc = _add(acc, _multiply_ntts(s[i], _ntt(u[i])))
    w = _sub(v, _inv_ntt(acc))
    return _byte_encode(1, _compress(1, w))


def is_valid_public_key(ek):
    """The check of an encapsulation key (FIPS 203, section 7.2): the length, and every coefficient below q"""
    if len(ek) != PUBLIC_KEY_BYTES:
        return False
    return all(ek[384 * i:384 * (i + 1)] == _byte_encode(12, [x % Q for x in _byte_decode(12, ek[384 * i:384 * (i + 1)])]) for i in range(K))


def keygen(d=None, z=None):
    """Returns (public key, secret key)"""
    d = os.urandom(32) if d is None else d
    z = os.urandom(32) if z is None else z
    ek, dk_pke = _pke_keygen(d)
    return ek, dk_pke + ek + _h(ek) + z


def encaps(ek, m=None):
    """Returns (ciphertext, shared secret)"""
    assert is_valid_public_key(ek)
    m = os.urandom(32) if m is None else m
    shared, r = _g(m + _h(ek))
    return _pke_encrypt(ek, m, r), shared


def decaps(dk, c):
    """Returns the shared secret. A ciphertext that was not made for the key gives a secret that
    depends on the secret key and the ciphertext, and no error."""
    assert len(dk) == SECRET_KEY_BYTES and len(c) == CIPHERTEXT_BYTES
    dk_pke = dk[:384 * K]
    ek = dk[384 * K:768 * K + 32]
    h = dk[768 * K + 32:768 * K + 64]
    z = dk[768 * K + 64:]
    m = _pke_decrypt(dk_pke, c)
    shared, r = _g(m + h)
    if c != _pke_encrypt(ek, m, r):
        return _j(z + c)
    return shared


class TestFrameworkMLKEM(unittest.TestCase):
    def test_roundtrip(self):
        for i in range(3):
            ek, dk = keygen(bytes([i]) * 32, bytes([i + 100]) * 32)
            self.assertEqual(len(ek), PUBLIC_KEY_BYTES)
            self.assertEqual(len(dk), SECRET_KEY_BYTES)
            self.assertTrue(is_valid_public_key(ek))
            c, shared = encaps(ek, bytes([i + 200]) * 32)
            self.assertEqual(len(c), CIPHERTEXT_BYTES)
            self.assertEqual(decaps(dk, c), shared)
            # A changed ciphertext gives another secret, the same one each time
            changed = bytes([c[0] ^ 1]) + c[1:]
            self.assertNotEqual(decaps(dk, changed), shared)
            self.assertEqual(decaps(dk, changed), decaps(dk, changed))

    def test_ntt(self):
        poly = [(7 * i * i + 3) % Q for i in range(N)]
        self.assertEqual(_inv_ntt(_ntt(poly)), poly)
        # Multiplication by the polynomial 1 changes nothing
        one = [1] + [0] * (N - 1)
        self.assertEqual(_inv_ntt(_multiply_ntts(_ntt(poly), _ntt(one))), poly)

    def test_public_key_check(self):
        ek, _ = keygen(b"\x01" * 32, b"\x02" * 32)
        self.assertFalse(is_valid_public_key(ek[:-1]))
        self.assertFalse(is_valid_public_key(b"\xff" * PUBLIC_KEY_BYTES))
        # The largest coefficient that is allowed, and the first that is not
        self.assertTrue(is_valid_public_key(_byte_encode(12, [Q - 1] * N) * K + b"\x00" * 32))
        self.assertFalse(is_valid_public_key(_byte_encode(12, [Q] + [0] * (N - 1)) + _byte_encode(12, [0] * N) + b"\x00" * 32))
