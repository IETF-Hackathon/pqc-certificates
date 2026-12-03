"""Run every pure-ML-DSA trust anchor of the IETF pqc-certificates R5 zoo through two independent verifiers.
usage: python3 -I zoo.py <providers_dir> <out_dir>
Verifier 1: pyca/cryptography (OpenSSL 3.5 backend); verifier 2: the lab's plain-Python mldsa_ref (FIPS 204 from the text)."""
import sys, os, zipfile, glob, csv, time, json, traceback
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mldsa_ref as ref, mldsa_keys as mk
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives import serialization as ser

class SkipArtifact(Exception): pass
CRYPTO_PUB = {44: mldsa.MLDSA44PublicKey, 65: mldsa.MLDSA65PublicKey, 87: mldsa.MLDSA87PublicKey}
providers_dir, out_dir = sys.argv[1], sys.argv[2]
os.makedirs(out_dir, exist_ok=True)
log = open(os.path.join(out_dir, "zoo-log.txt"), "a")
def L(*a):
    s = " ".join(str(x) for x in a); print(s, flush=True); log.write(s + "\n"); log.flush()

def check_cert(der, ps):
    cert = x509.load_der_x509_certificate(der)
    oid = cert.signature_algorithm_oid.dotted_string
    if mk.OIDS.get(oid) != ps: raise SkipArtifact("signature algorithm %s is not ML-DSA-%d" % (oid, ps))
    pub = cert.public_key()
    pk = pub.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    assert isinstance(pub, CRYPTO_PUB[ps]), type(pub)
    tbs, sig = cert.tbs_certificate_bytes, cert.signature
    v1 = True
    try: CRYPTO_PUB[ps].from_public_bytes(pk).verify(sig, tbs)
    except Exception: v1 = False
    v2 = bool(ref.verify_internal(pk, bytes([0, 0]) + tbs, sig, ps=ps))
    return pk, v1, v2, cert

def check_private(path, ps, pk_cert):
    """returns dict type->(Y/N) for the forms found in this file, plus notes"""
    der = open(path, "rb").read()
    oid, inner = mk.pkcs8_inner(der)
    assert mk.OIDS.get(oid) == ps, ("priv oid", oid)
    forms = mk.parse_forms(inner)
    res, notes = {}, []
    sk_from_seed = None
    if "seed" in forms:
        k = ref.keygen_internal(forms["seed"], ps)
        ok_ref = k["pk"] == pk_cert
        ok_cr = None
        try:
            kc = ser.load_der_private_key(der, None) if "sk" not in forms else None
            if kc is not None: ok_cr = kc.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw) == pk_cert
        except Exception as e: notes.append("cryptography seed load: %r" % e); ok_cr = None
        res["seed"] = ok_ref and (ok_cr is not False)
        sk_from_seed = mk.sk_encode(k)
        if ok_cr is None: notes.append("seed: ref only (cryptography does not load this form)")
    if "sk" in forms:
        k = mk.sk_decode(forms["sk"], ps)
        ok = k["pk"] == pk_cert and k["t0_matches"] and k["tr_matches"]
        # usable key: sign with the expanded key (ref), verify with cryptography against the cert key
        msg = b"tyche zoo " + os.path.basename(path).encode()
        sig, it = ref.sign_internal(k, bytes([0, 0]) + msg)
        try: CRYPTO_PUB[ps].from_public_bytes(pk_cert).verify(sig, msg); ok_sig = True
        except Exception: ok_sig = False
        res["expandedkey"] = ok and ok_sig
        if not ok_sig: notes.append("sign with expanded key, verify with cryptography: FAIL")
    if "seed" in forms and "sk" in forms:
        res["both"] = res["seed"] and res["expandedkey"]
        res["consistent"] = sk_from_seed == forms["sk"]
    return res, notes

summary = {}
zips = sorted(glob.glob(os.path.join(providers_dir, "*", "artifacts_certs_r5.zip")) + glob.glob(os.path.join(providers_dir, "*", "*", "artifacts_certs_r5.zip")))
for zp in zips:
    rel = os.path.relpath(os.path.dirname(zp), providers_dir)
    producer = rel.replace("/", "_")
    xdir = os.path.join(out_dir, "x", producer); os.makedirs(xdir, exist_ok=True)
    with zipfile.ZipFile(zp) as z:
        names = [n for n in z.namelist() if n.endswith(".der") and not n.endswith("/")]
        for n in names:
            dest = os.path.join(xdir, os.path.basename(n))
            if not os.path.exists(dest): open(dest, "wb").write(z.read(n))
    rows = []
    tas = sorted(f for f in os.listdir(xdir) if f.endswith("_ta.der"))
    for ta in tas:
        base = ta[:-len("_ta.der")]
        oid = next((o for o in mk.OIDS if base.endswith(o)), None)
        if oid is None or "_with_" in base or base.split("_")[0] in ("catalyst", "chameleon", "composite"): continue  # hybrids: not pure ML-DSA
        ps = mk.OIDS[oid]
        t0 = time.time()
        try:
            pk, v1, v2, cert = check_cert(open(os.path.join(xdir, ta), "rb").read(), ps)
            rows.append((oid, "cert", "Y" if (v1 and v2) else "N"))
            L(f"{producer} {ta}: cert cryptography={v1} ref={v2} subject={cert.subject.rfc4514_string()!r}")
            have_both = False
            for form in ("seed", "expandedkey", "both"):
                pf = os.path.join(xdir, f"{base}_{form}_priv.der")
                if not os.path.exists(pf): continue
                try:
                    res, notes = check_private(pf, ps, pk)
                    if form == "both": have_both = True
                    if form in res: rows.append((oid, form, "Y" if res[form] else "N"))
                    if form == "both" and "consistent" in res: rows.append((oid, "consistent", "Y" if res["consistent"] else "N"))
                    L(f"  {form}: {res} {notes}")
                except Exception as e:
                    rows.append((oid, form, "N")); L(f"  {form}: ERROR {e!r}")
            # consistency across separate seed + expandedkey files when no _both file
            ps_f, pe_f = os.path.join(xdir, f"{base}_seed_priv.der"), os.path.join(xdir, f"{base}_expandedkey_priv.der")
            if not have_both and os.path.exists(ps_f) and os.path.exists(pe_f):
                try:
                    seed = mk.parse_forms(mk.pkcs8_inner(open(ps_f, "rb").read())[1])["seed"]
                    sk = mk.parse_forms(mk.pkcs8_inner(open(pe_f, "rb").read())[1])["sk"]
                    c = mk.sk_encode(ref.keygen_internal(seed, ps)) == sk
                    rows.append((oid, "consistent", "Y" if c else "N")); L(f"  consistent(seed vs expandedkey files): {c}")
                except Exception as e:
                    rows.append((oid, "consistent", "N")); L(f"  consistent: ERROR {e!r}")
        except SkipArtifact as e:
            L(f"{producer} {ta}: SKIP {e}")
        except Exception as e:
            rows.append((oid, "cert", "N")); L(f"{producer} {ta}: ERROR {e!r}"); traceback.print_exc(file=log)
        L(f"  ({time.time()-t0:.1f}s)")
    if rows:
        cdir = os.path.join(out_dir, "compatMatrices", "artifacts_certs_r5"); os.makedirs(cdir, exist_ok=True)
        with open(os.path.join(cdir, f"{producer}_tyche.csv"), "w", newline="") as f:
            w = csv.writer(f); w.writerow(["key_algorithm_oid", "type", "test_result"])
            for r in rows: w.writerow(r)
        summary[producer] = rows
    else:
        L(f"{producer}: no pure ML-DSA trust anchors")
json.dump(summary, open(os.path.join(out_dir, "summary.json"), "w"), indent=1)
tot = sum(len(v) for v in summary.values()); bad = sum(1 for v in summary.values() for r in v if r[2] == "N")
L(f"DONE providers={len(summary)} rows={tot} N={bad}")
