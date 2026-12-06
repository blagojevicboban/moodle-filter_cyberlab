# Changelog

## 0.4.0 (2026120600), 2026-12-06

- Phase C1: classic ciphers: Playfair, Hill 2x2, single and double columnar transposition, one-time pad and crib dragging
  against a reused pad, Atbash, affine with all keys ranked, and breaking Vigenere (Kasiski, index of coincidence).
- Phase C2: modern cryptography: AES round by round (ECB and CBC, the ECB penguin), RC4 and a reused keystream, MD5, SHA-1,
  SHA-256 and SHA-512 side by side, the check of a downloaded file, modular arithmetic, the man in the middle of
  Diffie-Hellman, small elliptic curves (ECDH, ECDSA) and Base64. Tools can show picture outputs and take a file, which
  never leaves the browser.
- Phase C5: cracking stored hashes (MD5, NTLM, salted SHA-256, bcrypt; dictionary, rules and brute force) and the access
  control matrix with ACL and capability views and a least-privilege check.
- Colour theme button: light, dark and high contrast.
- Fix: the crack tool's hash-count output no longer overwrites the field with the stored hashes.
- 53 presets, 142 Node tests. Strings in en, sr_lt and sr_cr.

## 0.3.0 (2026120303), 2026-12-03

- Phase 2: application security, forensics and phishing. 27 ready exercises, 11 modules.
- Attack and fix: SQL injection (login and UNION over a small SQL engine), reflected and stored XSS with escaping and CSP,
  weak JWT (empty secret, alg none), IDOR and insecure cookies.
- Forensics: SSH brute force, port scan, access log and DNS traffic generators, security headers, and Base64, hex and URL
  decoding.
- Phishing lab: email indicators, SPF, DKIM and DMARC headers, certificate checks and TOTP (RFC 6238).
- 89 Node tests, browser test with all 27 exercises.

## 0.2.0 (2026120302), 2026-12-03

- Phase 1: cryptography modules (Caesar, Vigenere, frequency analysis, avalanche, HMAC, Diffie-Hellman, RSA, signatures),
  password lab and the first 10 exercises. A generic tool module, hints and the cyberlab-v1 scenario schema.

## 0.1.0 (2026120301), 2026-12-03

- Phase 0: scaffold, the cyberlab-v1 validator and the workspace frame.
