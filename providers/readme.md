# License note

All code files and zips containing sample data contained under `providers/` are intended to be directly processed by a computer and therefore are Code Components as defined in Section 4 of the IETF Trust Legal Provisions version 5 and are licensed under the Revised BSD License

# List of providers

# BouncyCastle

* Provider short name: `bc`
* Company name: BouncyCastle / KeyFactor
* Company website: https://www.keyfactor.com/products/implementing-cryptography/
* Implementation: {Proprietary, Open Source, OpenQuantumSafe/PQClean}
* Implementation link: https://github.com/bcgit


# Botan

* Provider short name: `botan`
* Company name:
* Company website:
* Implementation:
* Implementation link:


# Carl Wallace - Red Hound Software

* Provider short name: `carl-redhound`
* Company name: Red Hound Software
* Company website: http://www.hound.red/about.html
* Implementation: Open source certification path builder/validation library. Internally uses PQCrypto/PQClean for ml-dsa and ml-kem and RustCrypto for slh-dsa.

# Chunghwa Telecom Company (CHT)

* Provider short name: `cht`
* Company name: Chunghwa Telecom Company
* Company website: https://www.cht.com.tw
* Implementation: Proprietary wrapper for Bouncy Castle.

# Composite Crypto

* Provider short name: `composite-crypto`
* Company name: 
* Company website: 
* Implementation: Open source
* Implementation link: https://github.com/CompositeCrypto/composite-provider

# Corey Bonnell - Digicert

* Provider short name: `corey-digicert`
* Company name: Digicert
* Company website: https://www.digicert.com/
* Implementation: Proprietary, but internally uses OpenQuantumSafe?


# Crypto4A

* Provider short name: `crypto4a`
* Company name: Crypto4A Inc.
* Company website: https://www.crypto4a.com/
* Implementation: Proprietary


# Cryptonext Security

* Provider short name: `cryptonext`
* Company name: Cryptonext Security
* Company website: https://www.cryptonext-security.com/
* Implementation: Proprietary


# Entrust

* Provider short name: `entrust`
* Company name: Entrust
* Company website: https://www.entrust.com/
* Implementation: Entrust Security Toolkit for Java.  Proprietary, but internally uses openSSL for PQ crypto.

# Entrust-pkihub

* Provider short name: `entrust`
* Company name: Entrust
* Company website: https://www.entrust.com/
* Implementation: Entrust Cloud based PKI-HUB.  Proprietary, but internally uses openSSL for PQ crypto.

# Go crypto (standard library)

* Provider short name: `go-crypto`
* Company name: paschal533 (GitHub)
* Company website: https://github.com/paschal533
* Implementation: Open Source (Go standard library only)
* Implementation link: https://github.com/IETF-Hackathon/pqc-certificates/tree/master/providers/go-crypto


# ISI

* Provider short name: `isi-wolfssl`
* Company name: Industrial Systems Institute
* Company website: https://www.isi.gr/
* Implementation: WolfSSL, which internally uses WolfSSL, which internally uses OpenQuantumSafe. No artifacts were provided since they would not be different from other OQS artifacts, but test vectors are provided which test parsing other providers' artifacts with WolfSSL.
* Implementation link: https://github.com/wolfSSL

# Leancrypto

* Provider short name: `leancrypto`
* Company name:
* Company website: 
* Implementation: Open source certification path builder/validation library.
* Implementation link: https://github.com/smuellerDD/leancrypto

# noble-post-quantum (JavaScript)

* Provider short name: `noble-post-quantum`
* Company name: Quantum Daemons
* Company website: https://quantum.daemons.jp/
* Implementation: Open Source (JavaScript, built on the @noble/post-quantum library by Paul Miller, MIT; the provider's own code is Apache-2.0)
* Implementation link: https://github.com/IETF-Hackathon/pqc-certificates/tree/master/providers/noble-post-quantum

# PQShield

* Provider short name: `kris`
* Company name: PQShield
* Company website: https://pqshield.com/
* Implementation: Proprietary. It's a wrapper that internally uses proprietary ML-DSA implementation.


# OpenCA

* Provider short name: `openca`
* Company name: Open CA Research Labs
* Company website: https://www.openca.org/
* Implementation: Open sourceOpenCA / LibPKI. Internally uses OpenQuantumSafe?
* Implementation link: https://github.com/openca

# OpenJDK

* Provider short name: `openjdk`
* Company name: OpenJDK
* Company website: https://openjdk.org/
* Implementation: Open source
* Implementation link: https://github.com/openjdk/jdk

# Okwuosa (Cloudflare CIRCL)

* Provider short name: `okwuosa`
* Company name: paschal533 (GitHub)
* Company website: https://github.com/paschal533
* Implementation: Open Source (CIRCL for ML-DSA and ML-KEM; X.509 and PKCS#8 built by hand)
* Implementation link: https://github.com/IETF-Hackathon/pqc-certificates/tree/master/providers/okwuosa


# OpenSSL Composite Preliminary Implementation

* Provider short name: `openssl-composite-preliminary-impl`
* Company name: Entrust
* Company website: https://www.entrust.com/
* Implementation: Open source
* Implementation link: https://github.com/EntrustCorporation/openssl

# Open Quantum Safe

* Provider short name: `oqs`
* Company name: Open Quantum Safe
* Company website: https://openquantumsafe.org/
* Implementation: Open source
* Implementation link: https://github.com/open-quantum-safe/


# GNU TLS

* Provider short name: `oqs-gnutls`
* Company name: GNU TLS
* Company website: https://www.gnutls.org/
* Implementation: GNU TLS using OpenQuantumSafe.
* Implementation link: https://github.com/gnutls/gnutls

# Seventh Sense AI (QuantCrypt)

* Provider short name: `seventhsense.ai`
* Company name: Seventh Sense Artificial Intelligence
* Company website: https://seventhsense.ai
* Implementation: Open source
* Implementation link: https://github.com/codespree/quantcrypt

# Tyche Institute

* Provider short name: `tyche`
* Company name: Tyche Institute
* Company website: https://tyche.institute
* Implementation: Open source (pyca/cryptography + plain-Python FIPS 204 reference)
* Implementation link: https://github.com/IETF-Hackathon/pqc-certificates/tree/master/providers/tyche/tools
