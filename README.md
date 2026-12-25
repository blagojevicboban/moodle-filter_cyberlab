# CyberLab filter for Moodle (filter_cyberlab)

**Website:** [CyberLab on CodeLab Edu](https://codelabedu.com/cybersecurity-labs-moodle) · [playground](https://codelabedu.com/play-cyberlab) · [free question packs](https://codelabedu.com/packs)

CyberLab turns an embedded exercise into a live cybersecurity laboratory in the browser: classic and modern cryptography,
application security (attack and fix), log and phishing analysis, and CTF tasks. Everything runs in the browser over simulated
objects: no vulnerable server is needed and nothing the student does can reach the real server.

**Status: 0.3.0 alpha (phase 2).** Eleven modules and 52 ready exercises, all in the browser and tested in Node and in a real
browser:

- **crypto_classic:** Caesar (with all 25 shifts listed), Vigenere, frequency analysis with a letter chart, Playfair,
  Hill (2x2), single and double columnar transposition, the one-time pad (letters and XOR) with crib dragging against a
  reused key, Atbash and affine ciphers, and breaking Vigenere with Kasiski, the index of coincidence and English or
  Serbian letter frequencies.
- **crypto_modern:** SHA-256 avalanche, HMAC integrity, Diffie-Hellman, small-number RSA, digital signature; AES round by
  round (FIPS 197 example, 128, 192 and 256 bit keys), ECB and CBC with PKCS#7 padding and the ECB penguin picture; RC4 and a
  reused keystream; MD5, SHA-1, SHA-256 and SHA-512 side by side and the check of a downloaded file; modular arithmetic
  with square and multiply and extended Euclid, the Ulam spiral; the man in the middle of Diffie-Hellman with and without
  signatures; small elliptic curves with ECDH and ECDSA; Base64.
- **password_lab:** entropy and search time, salt and a rainbow table; cracking stored MD5, NTLM and salted SHA-256 hashes with a dictionary, rules and brute force (with the number of hashes and the time on a graphics card); the access control matrix with least privilege, shown by resource (ACL) and by user (capabilities).
- **appsec_sqli, appsec_xss, appsec_jwt, appsec_idor, appsec_cookies:** attack and fix. The student first exploits a simulated
  vulnerability (SQL injection, reflected and stored XSS, a weak JWT, IDOR, insecure cookies) and then edits the code or the
  policy until the attack is blocked.
- **forensics_logs, forensics_headers:** simulated auth.log, firewall, access.log and DNS logs with a search field, security headers
  and a Base64, hex and URL payload decoder.
- **phishing_lab:** a phishing e-mail, SPF, DKIM and DMARC headers, the certificate of a fake Wi-Fi and TOTP codes.

A scenario can name a preset (`"preset": "rsa"`); its title, task and hints come from the language files (en, sr_lt, sr_cr).
Per-student flags and the quiz question come with qtype_cyberlab.

## Copies, class view and follow the teacher

- **Restore original** on every exercise. The reader's values are kept in the browser, and for students on the server
  too, so the same copy opens on another computer.
- **Class** (teachers): the copies of the students of an exercise as cards, with the green or red status line and the
  changed fields; Hide names for the projector, Show large, Open in my tool, a status bar with filters and the students
  who have not started. Copies are deleted after `keepdays` days without change (filter settings, default 365).
- **Broadcast live** (teachers): students are offered to follow the teacher's tool; Take a copy keeps the teacher's
  values, Stop following brings back their own.

Capabilities: `filter/cyberlab:sharework` (students), `filter/cyberlab:viewclasswork` and `filter/cyberlab:broadcast`
(teachers, editing teachers, managers). With separate groups a teacher sees and is followed only by their own groups.

## Scenario format

```json
{
  "schema": "cyberlab-v1",
  "module": "crypto_modern",
  "preset": "rsa",
  "params": {"p": 11, "q": 13, "e": 7, "m": 9},
  "mode": "calculate",
  "seed": "dynamic",
  "hints": ["..."],
  "grading": {"type": "composite", "steps": [
    {"id": "exploit", "type": "flag", "weight": 50},
    {"id": "patch", "type": "code_fix_pattern", "weight": 50}]}
}
```

A scenario never contains the expected flag or answer: those are derived on the server by `qtype_cyberlab`.

## Requirements

Moodle 4.5 to 5.3, PHP 8.2 or later. Tests: `node --import ./tests/register.mjs --test tests/unit/*.test.mjs`.

## Support the project

This plugin is free and open source, and every feature in it stays free. If it is useful in your teaching, you can support its development:

- [Sponsor on GitHub](https://github.com/sponsors/blagojevicboban)
- [Donate via PayPal](https://paypal.me/blagojevicboban)

A donation is voluntary. It does not unlock features or buy support. Bug reports and ideas are just as welcome in the issue tracker of this repository.

## License

GNU GPL v3 or later.
