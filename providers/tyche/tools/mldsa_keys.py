"""ML-DSA private-key forms (RFC 9881 / FIPS 204) on top of the plain-Python mldsa_ref.py in this directory.
seed      : [0] IMPLICIT OCTET STRING (SIZE 32)      -> bytes 80 20 || seed
expandedKey: OCTET STRING (SIZE sk)                   -> bytes 04 82 LL LL || sk
both      : SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }
All three sit inside the PKCS#8 privateKey OCTET STRING."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mldsa_ref as ref

OIDS = {"2.16.840.1.101.3.4.3.17": 44, "2.16.840.1.101.3.4.3.18": 65, "2.16.840.1.101.3.4.3.19": 87}

def sk_len(ps):
    P = ref.PARAMS[ps]
    eb = 32 * (2 * ref.PARAMS[ps]["eta"]).bit_length()  # eta=2 -> 96, eta=4 -> 128
    return 128 + eb * (P["l"] + P["k"]) + 416 * P["k"]

def der_read(b, off=0):
    """return (tag, content, next_off)"""
    tag = b[off]; off += 1
    l = b[off]; off += 1
    if l & 0x80:
        n = l & 0x7f; l = int.from_bytes(b[off:off + n], "big"); off += n
    return tag, b[off:off + l], off + l

def pkcs8_inner(der):
    """-> (algorithm OID string, privateKey OCTET STRING content)"""
    t, body, _ = der_read(der); assert t == 0x30
    t, ver, o = der_read(body); assert t == 0x02
    t, alg, o = der_read(body, o); assert t == 0x30
    t, oid, _ = der_read(alg); assert t == 0x06
    t, pk, o = der_read(body, o); assert t == 0x04
    return oid_str(oid), pk

def oid_str(b):
    first = b[0]; parts = [str(first // 40), str(first % 40)]; v = 0
    for c in b[1:]:
        v = (v << 7) | (c & 0x7f)
        if not c & 0x80: parts.append(str(v)); v = 0
    return ".".join(parts)

def parse_forms(inner):
    """-> dict with optional 'seed' (32 B) and 'sk' (bytes)"""
    t, c, o = der_read(inner)
    out = {}
    if t == 0x80: out["seed"] = c
    elif t == 0x04: out["sk"] = c
    elif t == 0x30:
        t1, c1, o1 = der_read(c); assert t1 == 0x04 and len(c1) == 32; out["seed"] = c1
        t2, c2, _ = der_read(c, o1); assert t2 == 0x04; out["sk"] = c2
    else: raise ValueError("unknown form tag %02x" % t)
    assert o == len(inner), "trailing bytes"
    return out

def sk_encode(key):
    P = key["P"]; eta = P["eta"]
    out = key["rho"] + key["K"] + key["tr"]
    c = lambda p: [ref.modpm(x, ref.Q) for x in p]
    out += b"".join(ref.bitpack(c(p), eta, eta) for p in key["s1"])
    out += b"".join(ref.bitpack(c(p), eta, eta) for p in key["s2"])
    out += b"".join(ref.bitpack(c(p), (1 << 12) - 1, 1 << 12) for p in key["t0"])
    return out

def sk_decode(sk, ps):
    P = ref.PARAMS[ps]; eta = P["eta"]
    eb = 32 * (2 * eta).bit_length()
    assert len(sk) == sk_len(ps), (len(sk), sk_len(ps))
    rho, K, tr = sk[:32], sk[32:64], sk[64:128]
    off = 128
    s1 = []
    n = lambda p: [x % ref.Q for x in p]
    for _ in range(P["l"]): s1.append(n(ref.bitunpack(sk[off:off + eb], eta, eta))); off += eb
    s2 = []
    for _ in range(P["k"]): s2.append(n(ref.bitunpack(sk[off:off + eb], eta, eta))); off += eb
    t0 = []
    for _ in range(P["k"]): t0.append(n(ref.bitunpack(sk[off:off + 416], (1 << 12) - 1, 1 << 12))); off += 416
    Ah = ref.expand_a(rho, P)
    # recompute t = A s1 + s2, then pk = rho || t1
    t = [ref.padd(ref.intt(p), s) for p, s in zip(ref.matvec(Ah, [ref.ntt(s) for s in s1]), s2)]
    t1, t0r = [], []
    for p in t:
        a, b = zip(*[ref.power2round(c) for c in p]); t1.append(list(a)); t0r.append(list(b))
    pk = ref.pk_encode(rho, t1)
    return dict(P=P, ps=ps, rho=rho, K=K, tr=tr, s1=s1, s2=s2, t0=t0, t1=t1, pk=pk, Ah=Ah,
                t0_matches=([[x % ref.Q for x in p] for p in t0r] == t0), tr_matches=(ref.H(pk, 64) == tr))

def der_len(n):
    if n < 0x80: return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big"); return bytes([0x80 | len(b)]) + b

def der_tlv(tag, content): return bytes([tag]) + der_len(len(content)) + content

def pkcs8(oid, inner):
    return der_tlv(0x30, der_tlv(0x02, b"\x00") + der_tlv(0x30, der_tlv(0x06, oid)) + der_tlv(0x04, inner))

def form_seed(seed): return der_tlv(0x80, seed)
def form_expanded(sk): return der_tlv(0x04, sk)
def form_both(seed, sk): return der_tlv(0x30, der_tlv(0x04, seed) + der_tlv(0x04, sk))
