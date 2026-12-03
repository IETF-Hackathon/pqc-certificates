"""mldsa_ref.py: a plain-Python ML-DSA (FIPS 204) used ONLY to build and check test artifacts.
Written from FIPS 204 (August 2024) algorithm numbers given in comments. Not constant time; test keys only.
Parameter sets 44/65/87. Cross-checked against pyca/cryptography 49.0.0 by make_tyche_artifacts.py and zoo.py."""
import hashlib

Q = 8380417
N = 256
D = 13
PARAMS = {
    44: dict(k=4, l=4, eta=2, tau=39, lam=128, g1=1 << 17, g2=(Q - 1) // 88, omega=80),
    65: dict(k=6, l=5, eta=4, tau=49, lam=192, g1=1 << 19, g2=(Q - 1) // 32, omega=55),
    87: dict(k=8, l=7, eta=2, tau=60, lam=256, g1=1 << 19, g2=(Q - 1) // 32, omega=75),
}
for _p in PARAMS.values():
    _p["beta"] = _p["tau"] * _p["eta"]


def H(b, n):
    return hashlib.shake_256(b).digest(n)


def brv8(x):
    return int("{:08b}".format(x)[::-1], 2)


ZETAS = [pow(1753, brv8(i), Q) for i in range(256)]


def ntt(w):  # Algorithm 41
    a = list(w)
    m = 0
    ln = 128
    while ln >= 1:
        st = 0
        while st < 256:
            m += 1
            z = ZETAS[m]
            for j in range(st, st + ln):
                t = z * a[j + ln] % Q
                a[j + ln] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
            st += 2 * ln
        ln //= 2
    return a


def intt(a):  # Algorithm 42
    w = list(a)
    m = 256
    ln = 1
    while ln < 256:
        st = 0
        while st < 256:
            m -= 1
            z = -ZETAS[m]
            for j in range(st, st + ln):
                t = w[j]
                w[j] = (t + w[j + ln]) % Q
                w[j + ln] = (t - w[j + ln]) % Q
                w[j + ln] = z * w[j + ln] % Q
            st += 2 * ln
        ln *= 2
    f = 8347681
    return [x * f % Q for x in w]


def pmul(a, b):
    return [x * y % Q for x, y in zip(a, b)]


def padd(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def psub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def modpm(r, a):  # r mod+- a
    r %= a
    if r > a // 2:
        r -= a
    return r


def bitlen(x):
    return x.bit_length()


# ---- bit packing (Algorithms 16-21) ----
def simple_bitpack(w, b):
    nb = bitlen(b)
    acc = 0
    for i, c in enumerate(w):
        acc |= c << (i * nb)
    return acc.to_bytes(32 * nb, "little")


def simple_bitunpack(v, b):
    nb = bitlen(b)
    acc = int.from_bytes(v, "little")
    m = (1 << nb) - 1
    return [(acc >> (i * nb)) & m for i in range(256)]


def bitpack(w, a, b):
    nb = bitlen(a + b)
    acc = 0
    for i, c in enumerate(w):
        acc |= (b - c) << (i * nb)
    return acc.to_bytes(32 * nb, "little")


def bitunpack(v, a, b):
    nb = bitlen(a + b)
    acc = int.from_bytes(v, "little")
    m = (1 << nb) - 1
    return [b - ((acc >> (i * nb)) & m) for i in range(256)]


def hint_bitpack(h, P):  # Algorithm 20
    om, k = P["omega"], P["k"]
    y = bytearray(om + k)
    idx = 0
    for i in range(k):
        for j in range(256):
            if h[i][j]:
                y[idx] = j
                idx += 1
        y[om + i] = idx
    return bytes(y)


def hint_bitunpack(y, P):  # Algorithm 21: returns None for bottom
    om, k = P["omega"], P["k"]
    h = [[0] * 256 for _ in range(k)]
    idx = 0
    for i in range(k):
        if y[om + i] < idx or y[om + i] > om:
            return None
        first = idx
        while idx < y[om + i]:
            if idx > first and y[idx - 1] >= y[idx]:
                return None
            h[i][y[idx]] = 1
            idx += 1
    for i in range(idx, om):
        if y[i] != 0:
            return None
    return h


def hint_bitunpack_loose(y, P):
    """Decoder WITHOUT the three refusal checks (what a lax verifier would compute); for crafting only."""
    om, k = P["omega"], P["k"]
    h = [[0] * 256 for _ in range(k)]
    idx = 0
    for i in range(k):
        lim = min(y[om + i], om + k)
        while idx < lim and idx < len(y):
            h[i][y[idx]] = 1
            idx += 1
    return h


def sizes(P):
    k, l = P["k"], P["l"]
    zb = 32 * (1 + bitlen(P["g1"] - 1))
    return dict(pk=32 + 320 * k, ct=P["lam"] // 4, zpoly=zb, z=l * zb, h=P["omega"] + k,
                sig=P["lam"] // 4 + l * zb + P["omega"] + k)


# ---- sampling (Algorithms 29-34) ----
def sample_in_ball(rho, P):
    tau = P["tau"]
    x = hashlib.shake_256(rho).digest(8 + 1024)
    s = x[:8]
    hbits = int.from_bytes(s, "little")
    pos = 8
    c = [0] * 256
    for i in range(256 - tau, 256):
        j = x[pos]
        pos += 1
        while j > i:
            j = x[pos]
            pos += 1
        c[i] = c[j]
        c[j] = 1 - 2 * ((hbits >> (i + tau - 256)) & 1)
    return [v % Q for v in c]


def rej_ntt_poly(seed):
    x = hashlib.shake_128(seed).digest(3 * 1024)
    a = []
    p = 0
    while len(a) < 256:
        b0, b1, b2 = x[p], x[p + 1], x[p + 2]
        p += 3
        z = ((b2 & 127) << 16) | (b1 << 8) | b0
        if z < Q:
            a.append(z)
    return a


def rej_bounded_poly(seed, eta):
    x = hashlib.shake_256(seed).digest(1024)
    a = []
    p = 0
    while len(a) < 256:
        b = x[p]
        p += 1
        for z in (b & 15, b >> 4):
            if len(a) >= 256:
                break
            if eta == 2 and z < 15:
                a.append((2 - z % 5) % Q)
            elif eta == 4 and z < 9:
                a.append((4 - z) % Q)
    return a


def expand_a(rho, P):
    return [[rej_ntt_poly(rho + bytes([s, r])) for s in range(P["l"])] for r in range(P["k"])]


def expand_s(rhop, P):
    s1 = [rej_bounded_poly(rhop + r.to_bytes(2, "little"), P["eta"]) for r in range(P["l"])]
    s2 = [rej_bounded_poly(rhop + (r + P["l"]).to_bytes(2, "little"), P["eta"]) for r in range(P["k"])]
    return s1, s2


def expand_mask(rhopp, mu, P):
    c = 1 + bitlen(P["g1"] - 1)
    out = []
    for r in range(P["l"]):
        v = H(rhopp + (mu + r).to_bytes(2, "little"), 32 * c)
        out.append([x % Q for x in bitunpack(v, P["g1"] - 1, P["g1"])])
    return out


# ---- rounding (Algorithms 35-40) ----
def power2round(r):
    rp = r % Q
    r0 = modpm(rp, 1 << D)
    return (rp - r0) >> D, r0


def decompose(r, P):
    g2 = P["g2"]
    rp = r % Q
    r0 = modpm(rp, 2 * g2)
    if rp - r0 == Q - 1:
        return 0, r0 - 1
    return (rp - r0) // (2 * g2), r0


def highbits(r, P):
    return decompose(r, P)[0]


def lowbits(r, P):
    return decompose(r, P)[1]


def make_hint(z, r, P):
    return int(highbits(r, P) != highbits(r + z, P))


def use_hint(h, r, P):
    m = (Q - 1) // (2 * P["g2"])
    r1, r0 = decompose(r, P)
    if h == 1 and r0 > 0:
        return (r1 + 1) % m
    if h == 1 and r0 <= 0:
        return (r1 - 1) % m
    return r1


def w1_encode(w1, P):
    b = (Q - 1) // (2 * P["g2"]) - 1
    return b"".join(simple_bitpack(p, b) for p in w1)


def matvec(Ah, vh):
    out = []
    for row in Ah:
        acc = [0] * 256
        for a, v in zip(row, vh):
            acc = padd(acc, pmul(a, v))
        out.append(acc)
    return out


def inf_norm(vec):
    return max(abs(modpm(c, Q)) for p in vec for c in p)


# ---- keys (Algorithms 6, 22-25) ----
def keygen_internal(xi, ps=65):
    P = PARAMS[ps]
    x = H(xi + bytes([P["k"], P["l"]]), 128)
    rho, rhop, K = x[:32], x[32:96], x[96:]
    Ah = expand_a(rho, P)
    s1, s2 = expand_s(rhop, P)
    t = [padd(intt(p), s) for p, s in zip(matvec(Ah, [ntt(s) for s in s1]), s2)]
    t1, t0 = [], []
    for p in t:
        a, b = zip(*[power2round(c) for c in p])
        t1.append(list(a))
        t0.append(list(b))
    pk = rho + b"".join(simple_bitpack(p, (1 << 10) - 1) for p in t1)
    tr = H(pk, 64)
    return dict(P=P, ps=ps, rho=rho, K=K, tr=tr, s1=s1, s2=s2, t0=t0, t1=t1, pk=pk, Ah=Ah)


def pk_decode(pk, P):
    rho = pk[:32]
    t1 = [simple_bitunpack(pk[32 + 320 * i:32 + 320 * (i + 1)], (1 << 10) - 1) for i in range(P["k"])]
    return rho, t1


def pk_encode(rho, t1):
    return rho + b"".join(simple_bitpack(p, (1 << 10) - 1) for p in t1)


def sig_encode(ct, z, h, P):
    return ct + b"".join(bitpack([modpm(c, Q) for c in p], P["g1"] - 1, P["g1"]) for p in z) + hint_bitpack(h, P)


def sig_decode(sig, P, loose=False):
    S = sizes(P)
    ct = sig[:S["ct"]]
    z = []
    off = S["ct"]
    for i in range(P["l"]):
        z.append(bitunpack(sig[off:off + S["zpoly"]], P["g1"] - 1, P["g1"]))
        off += S["zpoly"]
    hb = sig[off:off + S["h"]]
    h = hint_bitunpack_loose(hb, P) if loose else hint_bitunpack(hb, P)
    return ct, z, h


# ---- sign / verify internal (Algorithms 7, 8) ----
def sign_internal(key, Mp, rnd=bytes(32), zbound_slack=0, want=None, max_iter=2000):
    """zbound_slack > 0 relaxes the z check (crafting only). want(z) can force more iterations."""
    P = key["P"]
    S1h = [ntt(s) for s in key["s1"]]
    S2h = [ntt(s) for s in key["s2"]]
    T0h = [ntt(s) for s in key["t0"]]
    mu = H(key["tr"] + Mp, 64)
    rhopp = H(key["K"] + rnd + mu, 64)
    kappa = 0
    for it in range(max_iter):
        y = expand_mask(rhopp, kappa, P)
        kappa += P["l"]
        w = [intt(p) for p in matvec(key["Ah"], [ntt(p) for p in y])]
        w1 = [[highbits(c, P) for c in p] for p in w]
        ct = H(mu + w1_encode(w1, P), P["lam"] // 4)
        ch = ntt(sample_in_ball(ct, P))
        cs1 = [intt(pmul(ch, s)) for s in S1h]
        cs2 = [intt(pmul(ch, s)) for s in S2h]
        z = [padd(a, b) for a, b in zip(y, cs1)]
        r0 = [[lowbits(c, P) for c in psub(a, b)] for a, b in zip(w, cs2)]
        if inf_norm(z) >= P["g1"] - P["beta"] + zbound_slack:
            continue
        if max(abs(c) for p in r0 for c in p) >= P["g2"] - P["beta"]:
            continue
        ct0 = [intt(pmul(ch, t)) for t in T0h]
        h = [[make_hint((-a) % Q, (b - c + a) % Q, P) for a, b, c in zip(pa, pw, pc)]
             for pa, pw, pc in zip(ct0, w, cs2)]
        if inf_norm(ct0) >= P["g2"] or sum(map(sum, h)) > P["omega"]:
            continue
        if want is not None and not want(z):
            continue
        return sig_encode(ct, z, h, P), it + 1
    raise RuntimeError("no signature")


def verify_internal(pk, Mp, sig, ps=65, loose_hints=False):
    P = PARAMS[ps]
    S = sizes(P)
    if len(pk) != S["pk"] or len(sig) != S["sig"]:
        return False
    rho, t1 = pk_decode(pk, P)
    ct, z, h = sig_decode(sig, P, loose=loose_hints)
    if h is None:
        return False
    Ah = expand_a(rho, P)
    tr = H(pk, 64)
    mu = H(tr + Mp, 64)
    ch = ntt(sample_in_ball(ct, P))
    zh = [ntt([c % Q for c in p]) for p in z]
    Az = matvec(Ah, zh)
    t1h = [ntt([(c << D) % Q for c in p]) for p in t1]
    wa = [intt(psub(a, pmul(ch, t))) for a, t in zip(Az, t1h)]
    w1 = [[use_hint(hb, c, P) for hb, c in zip(hp, wp)] for hp, wp in zip(h, wa)]
    ct2 = H(mu + w1_encode(w1, P), P["lam"] // 4)
    znorm = max(abs(c) for p in z for c in p)
    return znorm < P["g1"] - P["beta"] and ct == ct2


def forge_zero_t1(rho, Mp, z, h=None, ps=65):
    """For a public key rho || t1=0, verification computes w' = A z (Algorithm 8 step 9 with t1 = 0).
    Any z and any hint vector then give a signature that passes the c-tilde comparison. Crafting only."""
    P = PARAMS[ps]
    pk = rho + bytes(320 * P["k"])
    if h is None:
        h = [[0] * 256 for _ in range(P["k"])]
    Ah = expand_a(rho, P)
    wa = [intt(p) for p in matvec(Ah, [ntt([c % Q for c in p]) for p in z])]
    w1 = [[use_hint(hb, c, P) for hb, c in zip(hp, wp)] for hp, wp in zip(h, wa)]
    mu = H(H(pk, 64) + Mp, 64)
    ct = H(mu + w1_encode(w1, P), P["lam"] // 4)
    return pk, ct, h


def mprime_pure(msg, ctx):
    assert len(ctx) <= 255
    return bytes([0, len(ctx)]) + ctx + msg


OIDS = {  # DER of the hash OIDs, FIPS 204 Algorithm 4 step 10-22 (NIST arc 2.16.840.1.101.3.4.2.x)
    "SHA2-256": (1, 32), "SHA2-384": (2, 48), "SHA2-512": (3, 64), "SHA2-224": (4, 28),
    "SHA2-512/224": (5, 28), "SHA2-512/256": (6, 32), "SHA3-224": (7, 28), "SHA3-256": (8, 32),
    "SHA3-384": (9, 48), "SHA3-512": (10, 64), "SHAKE-128": (11, 32), "SHAKE-256": (12, 64),
}


def oid_der(name):
    return bytes([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, OIDS[name][0]])


def prehash(name, msg):
    f = {"SHA2-256": hashlib.sha256, "SHA2-384": hashlib.sha384, "SHA2-512": hashlib.sha512,
         "SHA2-224": hashlib.sha224, "SHA3-224": hashlib.sha3_224, "SHA3-256": hashlib.sha3_256,
         "SHA3-384": hashlib.sha3_384, "SHA3-512": hashlib.sha3_512}
    if name in f:
        return f[name](msg).digest()
    if name == "SHAKE-128":
        return hashlib.shake_128(msg).digest(32)
    if name == "SHAKE-256":
        return hashlib.shake_256(msg).digest(64)
    if name == "SHA2-512/224":
        return hashlib.new("sha512_224", msg).digest()
    if name == "SHA2-512/256":
        return hashlib.new("sha512_256", msg).digest()
    raise KeyError(name)


def mprime_hash(ph, ctx, name):
    return bytes([1, len(ctx)]) + ctx + oid_der(name) + ph
