// This file is part of Moodle - http://moodle.org/
//
// Moodle is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Moodle is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Moodle.  If not, see <http://www.gnu.org/licenses/>.

/**
 * Unit tests for C4 (PKI), C6 (WEP/WPA2/TLS), C7 (Web/OS), C8 (Intro/CERT) and C9 (curriculum presets).
 *
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import test from 'node:test';
import assert from 'node:assert/strict';

import {
    SAMPLE_CERTS, SAMPLE_CRL, pemToDer, parseX509, verifyX509,
    gpgKeypair, gpgSign, gpgVerify, gpgEncrypt, gpgDecrypt, acmeChallenge, acmeVerify,
} from '../../amd/src/lib/pki-lazy.js';
import {wepReuse, wepCribDrag, wpa2Mic, wpa2Crack, tls13Handshake} from '../../amd/src/lib/netcrypto-lazy.js';
import {
    simulateCsrf, auditWebServer, scorePrivesc, gradeMalware, evaluateBackup, pkceChallenge, simulateOauth,
} from '../../amd/src/lib/webos-lazy.js';
import {gradePhases, validateCertReport} from '../../amd/src/lib/intro-lazy.js';
import {PRESETS, CURRICULUM_ZIS4} from '../../amd/src/presets-lazy.js';

test('C4 X.509 ASN.1/DER parser reads all sample certs and detects expiry, CRL revocation and fake CA', () => {
    const valid = parseX509(pemToDer(SAMPLE_CERTS.valid));
    assert.equal(valid.version, 3);
    assert.equal(valid.subject.CN, 'portal.school.example');
    assert.equal(verifyX509(valid, 'portal.school.example', '2026-12-06', SAMPLE_CRL).ok, true);

    const expired = parseX509(pemToDer(SAMPLE_CERTS.expired));
    assert.ok(verifyX509(expired, 'portal.school.example', '2026-12-06', SAMPLE_CRL).issues.includes('expired'));

    const revoked = parseX509(pemToDer(SAMPLE_CERTS.revoked));
    assert.ok(verifyX509(revoked, 'portal.school.example', '2026-12-06', SAMPLE_CRL).issues.includes('revoked'));

    const fake = parseX509(pemToDer(SAMPLE_CERTS.fake));
    const fakeCheck = verifyX509(fake, 'portal.school.example', '2026-12-06', SAMPLE_CRL);
    assert.equal(fakeCheck.ok, false);
    assert.ok(fakeCheck.issues.includes('selfsigned'));
    assert.ok(fakeCheck.issues.includes('weak_sig'));
});

test('C4 GnuPG sign/verify and encrypt/decrypt work for simulated partner', () => {
    const alice = gpgKeypair('Alice <alice@school.example>');
    const bob = gpgKeypair('Bob <bob@school.example>');
    const signed = gpgSign(alice, 'Hello Bob');
    assert.equal(gpgVerify(alice, signed).ok, true);
    assert.equal(gpgVerify(bob, signed).ok, false);

    const enc = gpgEncrypt(bob, 'Secret lab key');
    assert.deepEqual(gpgDecrypt(bob, enc), {ok: true, message: 'Secret lab key'});
    assert.equal(gpgDecrypt(alice, enc).ok, false);
});

test('C4 ACME HTTP-01 issues a valid PEM cert only when path and body match', () => {
    const ch = acmeChallenge('portal.school.example');
    assert.equal(acmeVerify('portal.school.example', '/wrong', ch.keyAuth).ok, false);
    assert.equal(acmeVerify('portal.school.example', ch.urlPath, 'wrong').ok, false);
    const ok = acmeVerify('portal.school.example', ch.urlPath, ch.keyAuth);
    assert.equal(ok.ok, true);
    assert.equal(parseX509(pemToDer(ok.pem)).subject.CN, 'portal.school.example');
});

test('C6 WEP IV reuse crib dragging reveals the other frame', () => {
    const res = wepReuse('wep-key', '1a2b3c', 'GET /grades.html HTTP/1.1', 'POST /login user=admin   ');
    const hits = wepCribDrag(res.xor, 'GET /');
    assert.ok(hits.some((h) => h.offset === 0 && h.text === 'POST '));
    const text = Buffer.from('GET /grades.html HTTP/1.1').toString('hex');
    const hexOf = (bytes) => Buffer.from(bytes).toString('hex');
    assert.notEqual(hexOf(res.c1), text);
    assert.equal(hexOf(wepReuse('wep-key', '1a2b3c', 'GET /', 'POST ').c1), hexOf(res.c1).slice(0, 10));
    assert.notEqual(hexOf(wepReuse('other', '1a2b3c', 'GET /grades.html HTTP/1.1', '').c1), hexOf(res.c1));
    assert.notEqual(hexOf(wepReuse('wep-key', '1a2b3d', 'GET /grades.html HTTP/1.1', '').c1), hexOf(res.c1));
    for (const iv of ['', '1a2b', 'xyz123', '1a2b3c4d']) {
        assert.equal(wepReuse('wep-key', iv, 'a', 'b'), null, iv);
    }
});

test('C6 WPA2 4-way handshake dictionary attack cracks a weak passphrase', () => {
    const hs = {ssid: 'SchoolLab', apMac: '00:11:22:33:44:55', staMac: 'aa:bb:cc:dd:ee:ff', anonce: 'aaaa', snonce: 'bbbb'};
    hs.mic = wpa2Mic('summer', hs).mic;
    const cracked = wpa2Crack(hs);
    assert.equal(cracked.found, 'summer');
});

test('C6 TLS 1.3 handshake aborts on fake cert and derives session key on valid cert', () => {
    assert.equal(tls13Handshake({host: 'portal.school.example', certSample: 'fake'}).ok, false);
    const ok = tls13Handshake({host: 'portal.school.example', certSample: 'valid', clientSecret: 19, serverSecret: 37});
    assert.equal(ok.ok, true);
    assert.equal(ok.sessionKey.length, 32);
});

test('C7 CSRF, web server hardening, privesc, malware, 3-2-1 backup and OAuth PKCE', () => {
    assert.equal(simulateCsrf({sameSite: 'None', checkToken: false, checkOrigin: false}).blocked, false);
    assert.equal(simulateCsrf({sameSite: 'Lax', checkToken: false, checkOrigin: false}).blocked, true);

    assert.equal(auditWebServer({dirListing: true, serverTokens: 'Full', serverStatus: true, unusedModules: true,
        logging: false}).ok, false);
    assert.equal(auditWebServer({dirListing: false, serverTokens: 'Prod', serverStatus: false, unusedModules: false,
        logging: true}).ok, true);

    assert.equal(scorePrivesc('suid_find, sudo_vim, cron_writable').ok, true);
    assert.equal(scorePrivesc('suid_find, suid_passwd').ok, false);

    assert.equal(gradeMalware('S1=ransomware\nS2=worm\nS3=trojan\nS4=spyware\nS5=backdoor\nS6=virus').ok, true);

    assert.equal(evaluateBackup({copies: 1, media: 1, offsite: false, immutable: false, encrypted: false}).ok, false);
    assert.equal(evaluateBackup({copies: 3, media: 2, offsite: true, immutable: true, encrypted: true}).ok, true);

    assert.equal(pkceChallenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'),
        'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
    assert.equal(simulateOauth({redirectUri: 'https://evil.example/cb', strictRedirect: false, usePkce: false}).ok, false);
    assert.equal(simulateOauth({redirectUri: 'https://evil.example/cb', strictRedirect: true, usePkce: true}).ok, true);
});

test('C8 attack phases and CERT incident report', () => {
    assert.equal(gradePhases('A1=recon, A2=scan, A3=access, A4=persist, A5=cover').ok, true);
    assert.equal(validateCertReport({category: '', timestamp: '', impact: '', measures: ''}).ok, false);
    assert.equal(validateCertReport({
        category: 'phishing_malware',
        timestamp: '2026-12-06 09:15',
        impact: 'Staff workstation infected with trojan',
        measures: 'Disconnected PC from network and reset user passwords',
    }).ok, true);
});

test('C9 CURRICULUM_ZIS4 references only existing presets', () => {
    assert.ok(CURRICULUM_ZIS4.length >= 30);
    for (const id of CURRICULUM_ZIS4) {
        assert.ok(PRESETS[id], `Missing preset in CURRICULUM_ZIS4: ${id}`);
    }
});
