# -*- coding: utf-8 -*-
"""RFC 8032 Ed25519 — pure-stdlib sign/verify (B-45 organ stamp).

Signing happens on the oracle host (the Mini, which has `cryptography`);
the floor only needs VERIFICATION, and this module keeps the floor
dependency-free (no new venv packages, no wheels to ship). The pure
implementation also lets the smoke test sign with an ephemeral test key.

Deterministic (RFC 8032, SHA-512 based); test vectors live in _smoke.py.
"""
import hashlib

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _sha512(b):
    return hashlib.sha512(b).digest()


def _recover_x(y, sign):
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0:
        return None
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _I % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _point_add(p1, p2):
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    # twisted Edwards homogeneous addition (Bernstein et al.), a = -1 for
    # the Ed25519 curve — handles identity + doubling
    a = z1 * z2 % _P
    b = a * a % _P
    c = x1 * x2 % _P
    d = y1 * y2 % _P
    e = _D * c * d % _P
    f = (b - e) % _P
    g = (b + e) % _P
    x3 = a * f * ((x1 + y1) * (x2 + y2) - c - d) % _P
    y3 = a * g * (d + c) % _P
    z3 = f * g % _P
    return (x3, y3, z3)


def _point_mul(s, p):
    q = (0, 1, 1)
    while s > 0:
        if s & 1:
            q = _point_add(q, p)
        p = _point_add(p, p)
        s >>= 1
    return q


def _point_equal(p1, p2):
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


_G = None


def _basepoint():
    global _G
    if _G is None:
        y = (4 * pow(5, _P - 2, _P)) % _P
        _G = (_recover_x(y, 0), y, 1)
    return _G


def _compress(p):
    x, y, z = p
    zi = pow(z, _P - 2, _P)
    x = x * zi % _P
    y = y * zi % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _expand(b):
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    sign = (b[31] >> 7) & 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1)


def sign(secret32, msg):
    """RFC 8032 deterministic signing; secret32 = 32-byte seed.
    k = SHA-512(R || A || M) — the public key rides in the challenge hash."""
    h = _sha512(secret32)
    a = int.from_bytes(h[:32], "little") & ((1 << 254) - 8) | (1 << 254)
    pub = _compress(_point_mul(a, _basepoint()))
    prefix = h[32:]
    r = int.from_bytes(_sha512(prefix + msg), "little") % _L
    rp = _compress(_point_mul(r, _basepoint()))
    k = int.from_bytes(_sha512(rp + pub + msg), "little") % _L
    s = (r + k * a) % _L
    return rp + int.to_bytes(s, 32, "little")


def public_key(secret32):
    """Derive the 32-byte public key from a 32-byte seed."""
    h = _sha512(secret32)
    a = int.from_bytes(h[:32], "little") & ((1 << 254) - 8) | (1 << 254)
    return _compress(_point_mul(a, _basepoint()))


def verify(public32, msg, sig64):
    """True iff sig64 is a valid Ed25519 signature over msg by public32."""
    if len(public32) != 32 or len(sig64) != 64:
        return False
    a = _expand(public32)
    if a is None:
        return False
    rs = sig64[:32]
    sb = sig64[32:]
    r = _expand(rs)
    if r is None:
        return False
    s = int.from_bytes(sb, "little")
    if s >= _L:
        return False
    k = int.from_bytes(_sha512(rs + public32 + msg), "little") % _L
    left = _point_mul(s, _basepoint())
    right = _point_add(r, _point_mul(k % _L, a))
    return _point_equal(left, right)


def fingerprint(public32):
    """Short public fingerprint: sha256(pub)[:16] hex (display/verification id)."""
    return hashlib.sha256(public32).hexdigest()[:16]
