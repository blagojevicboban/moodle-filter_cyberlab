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
 * Tests of the social engineering helpers: phishing indicators, authentication headers, certificate checks and TOTP.
 *
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {scoreIndicators, judgeAuth, checkCertificate, base32Decode, totp} from '../../amd/src/lib/social-lazy.js';

test('scoreIndicators counts the real indicators found and the wrong ticks', () => {
    assert.deepEqual(scoreIndicators({}), {found: 0, wrong: 0, total: 4});
    assert.deepEqual(scoreIndicators({domain: true, link: true, urgency: true, credentials: true}), {found: 4, wrong: 0, total: 4});
    assert.deepEqual(scoreIndicators({domain: true, attachment: true, name: true}), {found: 1, wrong: 2, total: 4});
});

const FORGED = [
    'Return-Path: <billing@mail-sender.example>',
    'From: "Acme Bank" <security@acme-bank.example>',
    'Authentication-Results: mx.example.org;',
    ' spf=fail smtp.mailfrom=mail-sender.example;',
    ' dkim=none;',
    ' dmarc=fail (p=none) header.from=acme-bank.example',
].join('\n');
const GENUINE = [
    'Return-Path: <news@mail.acme-bank.example>',
    'From: Acme Bank <news@acme-bank.example>',
    'Authentication-Results: mx.example.org; spf=pass smtp.mailfrom=mail.acme-bank.example;',
    ' dkim=pass header.d=acme-bank.example; dmarc=pass header.from=acme-bank.example',
].join('\n');

test('judgeAuth reads folded header lines and finds a forged sender', () => {
    const r = judgeAuth(FORGED);
    assert.equal(r.from, 'acme-bank.example');
    assert.equal(r.returnPath, 'mail-sender.example');
    assert.deepEqual(r.results.map((x) => [x.id, x.value, x.ok]),
        [['spf', 'fail', false], ['dkim', 'none', false], ['dmarc', 'fail', false], ['align', 'acme-bank.example / mail-sender.example', false]]);
});

test('judgeAuth accepts a message where everything passes and the domains are related', () => {
    assert.ok(judgeAuth(GENUINE).results.every((x) => x.ok));
    assert.ok(!judgeAuth(GENUINE.replace('header.d=acme-bank.example', 'header.d=other.example')).results.find((x) => x.id === 'align').ok);
    assert.equal(judgeAuth('').results.filter((x) => x.ok).length, 0);
});

const CERT = [
    'Subject: CN=bank.example',
    'Issuer: CN=Example Trust CA',
    'Not Before: 2026-01-10',
    'Not After: 2027-01-10',
    'SAN: bank.example, www.bank.example',
    'Signature: sha256WithRSAEncryption',
].join('\n');

test('checkCertificate accepts a good certificate for the host', () => {
    assert.ok(checkCertificate(CERT, 'bank.example').every((x) => x.ok));
    assert.ok(checkCertificate(CERT, 'www.bank.example').every((x) => x.ok));
});

test('checkCertificate finds a wrong host, expiry, a self-signed certificate and a weak signature, each on its own', () => {
    const bad = (text, host = 'bank.example') => checkCertificate(text, host).filter((x) => !x.ok).map((x) => x.id);
    assert.deepEqual(bad(CERT, 'evil.example'), ['host']);
    assert.deepEqual(bad(CERT.replace('2027-01-10', '2026-06-01')), ['dates']);
    assert.deepEqual(bad(CERT.replace('2026-01-10', '2026-12-01')), ['dates']);
    assert.deepEqual(bad(CERT.replace('CN=Example Trust CA', 'CN=bank.example')), ['issuer']);
    assert.deepEqual(bad(CERT.replace('sha256', 'sha1')), ['algorithm']);
    assert.deepEqual(bad(CERT.replace('Subject: CN=bank.example', 'Subject: CN=*.bank.example').replace('SAN: bank.example, www.bank.example', ''), 'www.bank.example'), []);
    assert.deepEqual(bad(CERT.replace('Subject: CN=bank.example', 'Subject: CN=*.bank.example').replace('SAN: bank.example, www.bank.example', ''), 'a.b.bank.example'), ['host']);
});

test('base32Decode reads the secret of an authenticator app', () => {
    assert.equal(new TextDecoder().decode(base32Decode('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ')), '12345678901234567890');
    assert.equal(new TextDecoder().decode(base32Decode('gezd gnbv-gy3t qojq GEZDGNBVGY3TQOJQ===')), '12345678901234567890');
    assert.equal(base32Decode('abc1'), null);
    assert.equal(base32Decode(''), null);
});

test('totp gives the RFC 6238 test values (HMAC-SHA1, 30 second step)', async() => {
    const secret = new TextEncoder().encode('12345678901234567890');
    const eight = async(t) => (await totp(secret, t, 8)).code;
    assert.equal(await eight(59), '94287082');
    assert.equal(await eight(1111111109), '07081804');
    assert.equal(await eight(1234567890), '89005924');
    assert.equal(await eight(2000000000), '69279037');
    const six = await totp(secret, 59, 6);
    assert.deepEqual([six.code, six.counter, six.left], ['287082', 1, 1]);
    assert.equal(six.hmac.length, 40);
    assert.equal((await totp(secret, 29)).code, (await totp(secret, 0)).code);
    assert.notEqual((await totp(secret, 30)).code, (await totp(secret, 0)).code);
});
