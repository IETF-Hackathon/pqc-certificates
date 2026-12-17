"""Generate Tyche's artifacts_certs_r5.zip: self-signed ML-DSA-44/65/87 trust anchors (20 years) and the three
RFC 9881 private-key forms. Keys: pyca/cryptography (tested with 49.0.0, which bundles OpenSSL 4.0.1). Expanded
keys: FIPS 204 skEncode in plain Python from the same seed, checked against the cryptography public key and by a
sign/verify round trip.
usage: python3 -I make_tyche_artifacts.py <out_dir>"""
import sys, os, zipfile, datetime, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mldsa_ref as ref, mldsa_keys as mk
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives import serialization as ser

out = sys.argv[1]; art = os.path.join(out, "artifacts"); os.makedirs(art, exist_ok=True)
SETS = {44: ("2.16.840.1.101.3.4.3.17", mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey),
        65: ("2.16.840.1.101.3.4.3.18", mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
        87: ("2.16.840.1.101.3.4.3.19", mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey)}
nb = datetime.datetime(2026, 12, 3, 0, 0, 0, tzinfo=datetime.timezone.utc)
na = datetime.datetime(2046, 12, 3, 0, 0, 0, tzinfo=datetime.timezone.utc)
def oid_der(s):
    a = [int(x) for x in s.split(".")]; b = bytes([40 * a[0] + a[1]])
    for v in a[2:]:
        chunk = [v & 0x7f]; v >>= 7
        while v: chunk.append(0x80 | (v & 0x7f)); v >>= 7
        b += bytes(reversed(chunk))
    return b
report = []
for ps, (oid, Priv, Pub) in SETS.items():
    key = Priv.generate(); seed = key.private_bytes_raw(); pk = key.public_key().public_bytes_raw()
    name = x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "EE"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Tyche Institute"),
                      x509.NameAttribute(NameOID.COMMON_NAME, f"Tyche ML-DSA-{ps} Test Trust Anchor")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(nb).not_valid_after(na)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, None))
    der = cert.public_bytes(ser.Encoding.DER)
    # independent checks
    c2 = x509.load_der_x509_certificate(der)
    assert c2.signature_algorithm_oid.dotted_string == oid
    Pub.from_public_bytes(pk).verify(c2.signature, c2.tbs_certificate_bytes)
    assert ref.verify_internal(pk, b"\0\0" + c2.tbs_certificate_bytes, c2.signature, ps=ps)
    k = ref.keygen_internal(seed, ps); assert k["pk"] == pk
    sk = mk.sk_encode(k); d = mk.sk_decode(sk, ps); assert d["pk"] == pk and d["tr_matches"] and d["t0_matches"]
    sig, _ = ref.sign_internal(d, b"\0\0" + b"round trip"); key.public_key().verify(sig, b"round trip")
    o = oid_der(oid)
    seed_p8 = mk.pkcs8(o, mk.form_seed(seed))
    assert seed_p8 == key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    assert ser.load_der_private_key(seed_p8, None).public_key().public_bytes_raw() == pk
    base = f"ml-dsa-{ps}-{oid}"
    files = {f"{base}_ta.der": der, f"{base}_seed_priv.der": seed_p8,
             f"{base}_expandedkey_priv.der": mk.pkcs8(o, mk.form_expanded(sk)),
             f"{base}_both_priv.der": mk.pkcs8(o, mk.form_both(seed, sk))}
    for fn, b in files.items():
        open(os.path.join(art, fn), "wb").write(b); report.append((fn, len(b), hashlib.sha256(b).hexdigest()))
    print(f"ML-DSA-{ps}: cert {len(der)} B, sk {len(sk)} B, checks ok")
with zipfile.ZipFile(os.path.join(out, "artifacts_certs_r5.zip"), "w", zipfile.ZIP_DEFLATED) as z:
    for fn in sorted(os.listdir(art)): z.write(os.path.join(art, fn), "artifacts/" + fn)
with open(os.path.join(out, "SHA256SUMS"), "w") as f:
    for fn, n, h in report: f.write(f"{h}  artifacts/{fn}\n")
print("zip written")
