# Changelog

## 1.0.0 (2027010100), 2027-01-01

- Graduated from beta to `MATURITY_STABLE` (1.0.0).
- Added optional `local_labtutor` floating Socratic tutor integration (`kind: cyberlab`).

## 0.11.0 (2026122801), 2026-12-28

- WEP exercise: the two frames are now really encrypted with RC4 and the key. Before, the captured frames were the plain text. An initialisation vector that is not 6 hexadecimal digits shows a message.
- Stored XSS: a Content-Security-Policy without `'unsafe-inline'`, or with a nonce, a hash or `'strict-dynamic'`, now also stops event handlers and `javascript:` addresses, as in a browser. The header name in front of the policy is accepted.
- IDOR: the fix can also be a guard such as `if (invoice.owner !== user) return 403;`.
- Serbian Cyrillic: ten texts showed `в0` instead of the value (durations, frequency analysis, avalanche, rainbow table), and technical words such as SQL, XSS, SSH, Ransomware and `cron_writable` are in Latin letters again.
- Attack phases, malware samples, the incident report, backup and CSRF results and TLS certificate problems are shown in the language of the reader.
- Class view: the values of the students are readable in the dark and high-contrast themes.
- The scenario example no longer has `seed`; it never had an effect. Older exercises with it still open.

## 0.10.1 (2026122800), 2026-12-28

- The Base64 exercise encodes an English text (`Hello, world!`). It was Serbian for everyone.

## 0.10.0 (2026122701), 2026-12-27

- True per-module lazy loading: `viewer.js` is now a thin entry point (~1.5 KB in `first.js`) that dynamically imports `viewer-lazy.js` and only the single exercise module needed on the page (`presets-lazy`, `schema-lazy`, `tool-lazy`, `classic-lazy`, and all 11 `modules/*-lazy`).
- True dark (`vs-dark`) and high-contrast (`hc-black`) themes via CSS custom properties (`--cl-*`) without `filter: invert(...)`, preserving accurate colours on `<canvas>` outputs (AES ECB penguin, Ulam spiral, LSB steganography).
- Collapsible hints (`<details>`), Bootstrap 5 mode badge, flex card header, mobile `@media (max-width: 768px)` rules, and quick Copy / Download PNG buttons on tool outputs (en, sr_lt, sr_cr).
- Deduplicated `js_call_amd` per `$PAGE` in `text_filter::filter()`, added Behat smoke test, fixed Privacy description and 4-plugin list in `description.html`, and promoted maturity to `MATURITY_BETA`.

## 0.9.2 - 2026-12-20

- Faster pages on the whole site: the internal modules are no longer part of the JavaScript that Moodle loads on every page (first.js). They are loaded only on pages that use the plugin.

## 0.9.1 (2026120900), 2026-12-09

- Colour theme follows the colour mode of Moodle (Moodle 5.3 and later) until the student picks a theme with the button; older Moodle stays light. The own choice, saved under codelab_theme, always wins. Inside the workspace Bootstrap stays light, so the dark theme is not inverted twice.

## 0.9.0 (2026120701), 2026-12-07

- Own copy and Restore original: the values a reader enters in the fields of a tool are kept in the browser and, for
  students (new capability filter/cyberlab:sharework), on the server, so the same copy opens on another computer (the
  newer one wins). Restore original brings back the exercise as it was given and removes the copy everywhere.
- Class view: a teacher (filter/cyberlab:viewclasswork) presses Class on an exercise and sees the copies of the students
  as cards: name, green, red or no status line, and the fields that differ from the original; Show large for the
  projector, Open in my tool, Hide names (Student 1, 2...), a bar of the statuses with filters and the students who have
  not started. With separate groups only the teacher's own groups. Refreshed every 20 seconds while open.
- Follow the teacher: a teacher (filter/cyberlab:broadcast) presses Broadcast live; students of the page are offered to
  follow (never automatic), the tool then shows the teacher's values with its fields locked, Take a copy keeps them,
  Stop following brings the student's own back. Polling over short web service calls, no WebSockets; a broadcast ends
  with the button, when the page is left, or two hours after its last change.
- New tables filter_cyberlab_work and filter_cyberlab_live (upgrade step 2026120700), web services, a daily cleanup task
  (setting keepdays, default 365 days), observers for deleted activities, courses and users, and a full privacy provider.
- PHPUnit tests of the web services, cleanup and privacy (ported from filter_codelab); Node tests of workstate.js.

## 0.8.0 (2026120600), 2026-12-06

- C1–C9 curriculum completion (73 presets, 48 AMD modules, all strings in en, sr_lt, sr_cr):
  - C2: ECB penguin now supports uploading a student picture locally in the browser (scaled to 96×96 greyscale).
  - C3: Steganography tools (LSB in pictures, SNOW white space).
  - C4 (PKI): Pure-JS ASN.1/DER X.509 certificate inspector (PEM/DER, chain, CRL, formats), GnuPG key exchange simulation, and Let's Encrypt ACME HTTP-01 flow.
  - C5: Password cracking (MD5, NTLM, NetNTLMv2/Responder, salted SHA-256, bcrypt), access control matrix, and 2FA analysis.
  - C6 (Wireless & TLS): WEP repeated-IV crib dragging, WPA2 4-way handshake dictionary attack, and TLS 1.3 handshake with certificate verification.
  - C7 (Web & OS): CSRF attack and fix, web server hardening, Linux privilege escalation audit, malware classification & IOCs, ransomware 3-2-1 backups, and OAuth 2.0 + PKCE.
  - C8 (Intro): Attack lifecycle phase mapping and National CERT incident report.
  - C9: Ordered `CURRICULUM_ZIS4` preset list following the 2024 curriculum "Zaštita IS IV".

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
