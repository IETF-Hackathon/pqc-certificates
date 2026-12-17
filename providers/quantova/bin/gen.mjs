// Generates R5 X.509 interop artifacts for Quantova, signed by qtv-crypto (empty context, pure mode).
// DER machinery is the IETF noble-post-quantum der.mjs helper, reused unchanged.
import { mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import * as der from '../lib/der.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const SIGNER = join(HERE, '..', 'signer', 'target', 'release', 'qtv-signer');
const PROVIDER = 'quantova';
const VALIDITY_YEARS = 20;

const hex = (u8) => Buffer.from(u8).toString('hex');
const unhex = (s) => new Uint8Array(Buffer.from(s.trim(), 'hex'));
const run = (args) => execFileSync(SIGNER, args).toString().trim().split('\n');
const sha1 = (b) => new Uint8Array(createHash('sha1').update(b).digest());

// --- qtv-crypto signer adapters ---
const mldsa = (variant) => ({
  seedLen: 32,
  keygen(seed) { const [pk, sk] = run([`mldsa${variant}-keygen`, hex(seed)]); return { publicKey: unhex(pk), secretKey: unhex(sk) }; },
  sign(msg, secretKey) { const [sig] = run([`mldsa${variant}-sign`, hex(secretKey), hex(msg)]); return unhex(sig); },
});
const slhdsa = () => ({
  keygen() { const [pk, sk] = run(['slhdsa-keygen']); return { publicKey: unhex(pk), secretKey: unhex(sk) }; },
  sign(msg, secretKey) { const [sig] = run(['slhdsa-sign', hex(secretKey), hex(msg)]); return unhex(sig); },
});
const mlkem = (variant) => ({
  seedLen: 64,
  keygen(seed) { const [ek, dk] = run([`mlkem${variant}-keygen`, hex(seed)]); return { publicKey: unhex(ek), secretKey: unhex(dk) }; },
});

const MLDSA = [['ml-dsa-65', '2.16.840.1.101.3.4.3.18', mldsa('65')], ['ml-dsa-87', '2.16.840.1.101.3.4.3.19', mldsa('87')]];
const SLHDSA = [['slh-dsa-shake-192s', '2.16.840.1.101.3.4.3.28', slhdsa()]];
const MLKEM = [['ml-kem-768', '2.16.840.1.101.3.4.4.2', mlkem('768'), 'ml-dsa-65'], ['ml-kem-1024', '2.16.840.1.101.3.4.4.3', mlkem('1024'), 'ml-dsa-87']];

function serial() { const s = randomBytes(16); s[0] = (s[0] & 0x7f) | 0x01; return new Uint8Array(s); }
function validity() {
  const start = new Date(Math.floor(Date.now() / 60000) * 60000);
  const end = new Date(start); end.setUTCFullYear(end.getUTCFullYear() + VALIDITY_YEARS);
  return { notBefore: start, notAfter: end };
}

function makeTA(friendly, oid, signer, keys) {
  const subject = der.name([[der.OID.commonName, `${PROVIDER} ${friendly} Root`]]);
  const skid = sha1(keys.publicKey);
  const { notBefore, notAfter } = validity();
  const tbs = der.tbsCertificate({
    serial: serial(), sigAlg: oid, issuer: subject, notBefore, notAfter, subject,
    spkiAlg: oid, publicKey: keys.publicKey,
    extensions: [
      der.extension(der.OID.basicConstraints, true, der.basicConstraints(true)),
      der.extension(der.OID.keyUsage, true, der.keyUsage(der.KEY_USAGE.digitalSignature, der.KEY_USAGE.keyCertSign, der.KEY_USAGE.cRLSign)),
      der.extension(der.OID.subjectKeyIdentifier, false, der.subjectKeyIdentifier(skid)),
      der.extension(der.OID.authorityKeyIdentifier, false, der.authorityKeyIdentifier(skid)),
    ],
  });
  const sig = signer.sign(tbs, keys.secretKey);
  return { der: der.certificate(tbs, oid, sig), subject, skid };
}

function makeEE(friendly, oid, keys, taOid, taSubject, taSkid, taSigner, taKeys) {
  const subject = der.name([[der.OID.commonName, `${PROVIDER} ${friendly} EE`]]);
  const { notBefore, notAfter } = validity();
  const tbs = der.tbsCertificate({
    serial: serial(), sigAlg: taOid, issuer: taSubject, notBefore, notAfter, subject,
    spkiAlg: oid, publicKey: keys.publicKey,
    extensions: [
      der.extension(der.OID.keyUsage, true, der.keyUsage(der.KEY_USAGE.keyEncipherment)),
      der.extension(der.OID.subjectKeyIdentifier, false, der.subjectKeyIdentifier(sha1(keys.publicKey))),
      der.extension(der.OID.authorityKeyIdentifier, false, der.authorityKeyIdentifier(taSkid)),
    ],
  });
  const sig = taSigner.sign(tbs, taKeys.secretKey);
  return der.certificate(tbs, taOid, sig);
}

const outDir = resolve(process.argv[2] || join(HERE, 'out'));
rmSync(outDir, { recursive: true, force: true });
mkdirSync(outDir, { recursive: true });
const files = [];
const put = (name, bytes) => { writeFileSync(join(outDir, name), bytes); files.push(name); };
const tas = {};

for (const [friendly, oid, signer] of MLDSA) {
  const seed = new Uint8Array(randomBytes(signer.seedLen));
  const keys = signer.keygen(seed);
  const ta = makeTA(friendly, oid, signer, keys);
  tas[friendly] = { ...ta, signer, keys, oid };
  const p = `${friendly}-${oid}`;
  put(`${p}_ta.der`, ta.der);
  put(`${p}_seed_priv.der`, der.oneAsymmetricKey(oid, der.latticeSeed(seed)));
  put(`${p}_expandedkey_priv.der`, der.oneAsymmetricKey(oid, der.latticeExpanded(keys.secretKey)));
  put(`${p}_both_priv.der`, der.oneAsymmetricKey(oid, der.latticeBoth(seed, keys.secretKey)));
}
for (const [friendly, oid, signer] of SLHDSA) {
  const keys = signer.keygen();
  const ta = makeTA(friendly, oid, signer, keys);
  const p = `${friendly}-${oid}`;
  put(`${p}_ta.der`, ta.der);
  put(`${p}_priv.der`, der.oneAsymmetricKey(oid, keys.secretKey)); // RFC 9909
}
for (const [friendly, oid, kem, taName] of MLKEM) {
  const seed = new Uint8Array(randomBytes(kem.seedLen));
  const keys = kem.keygen(seed);
  const ta = tas[taName];
  const ee = makeEE(friendly, oid, keys, ta.oid, ta.subject, ta.skid, ta.signer, ta.keys);
  const p = `${friendly}-${oid}`;
  put(`${p}_ee.der`, ee);
  put(`${p}_seed_priv.der`, der.oneAsymmetricKey(oid, der.latticeSeed(seed)));
  put(`${p}_expandedkey_priv.der`, der.oneAsymmetricKey(oid, der.latticeExpanded(keys.secretKey)));
  put(`${p}_both_priv.der`, der.oneAsymmetricKey(oid, der.latticeBoth(seed, keys.secretKey)));
}
console.log(`wrote ${files.length} files to ${outDir}`);
for (const f of files) console.log('  ' + f);
