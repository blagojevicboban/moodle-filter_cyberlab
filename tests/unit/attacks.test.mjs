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
 * Tests of the fast hashes, the password cracking exercise and the access control matrix.
 *
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {md4, md5, sha256, utf16le, hmacMd5} from '../../amd/src/lib/hashes-lazy.js';
import {hex, utf8} from '../../amd/src/lib/bytes-lazy.js';
import {HASH_TYPES, bruteForce, crack, parseEntries, parseCaptures, captureLine, parseMatrix, compareMatrix, variants} from '../../amd/src/lib/attacks-lazy.js';
import {PRESETS, expand} from '../../amd/src/presets-lazy.js';
import {describe as password} from '../../amd/src/modules/password_lab-lazy.js';

const enc = new TextEncoder();
const t = (key) => key;

const run = async(id, override = {}) => {
    const {config} = expand({schema: 'cyberlab-v1', module: PRESETS[id].module, preset: id});
    const d = password(config.params);
    const values = Object.fromEntries(d.fields.map((f) => [f.name, f.value]));
    return d.compute({...values, ...override}, t);
};

test('MD5 and SHA-256 agree with Node on lengths around the block size', () => {
    for (const length of [0, 1, 3, 55, 56, 57, 63, 64, 65, 119, 200]) {
        const bytes = enc.encode('x'.repeat(length));
        assert.equal(md5(bytes), createHash('md5').update(bytes).digest('hex'), `md5 ${length}`);
        assert.equal(sha256(bytes), createHash('sha256').update(bytes).digest('hex'), `sha256 ${length}`);
    }
});

test('MD4 and NTLM give the known values', () => {
    assert.equal(md4(new Uint8Array(0)), '31d6cfe0d16ae931b73c59d7e0c089c0');
    assert.equal(md4(enc.encode('abc')), 'a448017aaf21d8525fc10ae87aa6729d');
    assert.equal(HASH_TYPES.ntlm.hash('password'), '8846f7eaee8fb117ad06bdd830b7586c');
    assert.equal(utf16le('ab').length, 4);
});

test('brute force lists every candidate shortest first', () => {
    assert.deepEqual(Array.from(bruteForce('ab', 2)), ['a', 'b', 'aa', 'ab', 'ba', 'bb']);
    assert.equal(Array.from(bruteForce('0123456789', 3)).length, 10 + 100 + 1000);
});

test('rules make the usual variants and never the word itself', () => {
    const v = variants('summer', {cap: true, digits: true, leet: false, bang: false});
    assert.ok(v.includes('Summer24') && v.includes('summer2019') && !v.includes('summer'));
    assert.ok(variants('password', {cap: false, digits: false, leet: true, bang: false}).includes('p455w0rd'));
    assert.ok(variants('tiger', {cap: true, digits: true, leet: false, bang: true}).includes('Tiger2019!'));
});

test('the MD5 exercise: the dictionary breaks only the plain words, the rules and the brute force the rest', async() => {
    const names = (r) => r.outputs.results.split('\n').filter((l) => !l.endsWith(': ?')).map((l) => l.split(':')[0]);
    assert.deepEqual(names(await run('crack-md5')), ['alice']);
    const rules = await run('crack-md5', {rule_cap: true, rule_digits: true, rule_bang: true});
    assert.deepEqual(names(rules).sort(), ['alice', 'bob', 'dave']);
    const brute = await run('crack-md5', {rule_cap: true, rule_digits: true, rule_bang: true, charset: 'digits', maxlen: '4'});
    assert.deepEqual(names(brute).sort(), ['alice', 'bob', 'carol', 'dave']);
    assert.equal(brute.status.key, 'crack_some');
    assert.deepEqual(brute.status.a, {found: 4, total: 5});
    assert.ok(brute.outputs.results.includes('erin: ?'));
});

test('the NTLM exercise breaks the weak accounts and keeps the service account', async() => {
    const r = await run('crack-ntlm', {rule_cap: true, rule_digits: true, rule_leet: true});
    assert.ok(r.outputs.results.includes('Administrator: Welcome1'));
    assert.ok(r.outputs.results.includes('jsmith: p455w0rd'));
    assert.ok(r.outputs.results.includes('helpdesk: qwerty'));
    assert.ok(r.outputs.results.includes('svc_backup: ?'));
});

test('a salt multiplies the work by the number of users', () => {
    const rows = [['alice', 'dragon', 'k9Zq'], ['bob', 'dragon', 'p2Xe'], ['carol', 'dragon', 'm7Lw']];
    const salted = parseEntries(rows.map(([u, p, s]) => `${u}:${s}:${HASH_TYPES.sha256salt.hash(p, s)}`).join('\n'), true);
    const plain = parseEntries(rows.map(([u, p]) => `${u}:${HASH_TYPES.md5.hash(p)}`).join('\n'), false);
    const job = {dictionary: true, rules: {}, charset: '', maxLength: 1};
    const [a, b] = [crack({...job, type: 'md5', entries: plain}), crack({...job, type: 'sha256salt', entries: salted})];
    assert.equal(a.found.length, 3);
    assert.equal(b.found.length, 3);
    // Unsalted: one hash breaks all three at once. Salted: every user needs its own hash.
    assert.equal(a.hashes, a.found[0].hashes);
    assert.equal(b.hashes, 3 * a.hashes);
});

test('the cracking exercise refuses wrong input and stops at the limit', async() => {
    assert.equal((await run('crack-md5', {hashes: 'alice'})).status.key, 'crack_bad');
    assert.equal((await run('crack-salted', {hashes: 'alice:abc'})).status.key, 'crack_bad');
    const limit = await run('crack-md5', {dictionary: false, charset: 'lowerdigits', maxlen: '8'});
    assert.equal(limit.status.key, 'crack_limit');
    assert.equal(limit.outputs.hashcount, '1500000');
});

test('the bcrypt exercise: still broken by the dictionary, but a strong password and the limit stay out of reach', async() => {
    const r = await run('crack-bcrypt');
    assert.ok(r.outputs.results.includes('alice: dragon'));
    assert.ok(r.outputs.results.includes('bob: dragon'));
    assert.ok(r.outputs.results.includes("carol: ?"));
    assert.equal(r.status.key, 'crack_some');
    const limit = await run('crack-bcrypt', {dictionary: false, charset: 'digits', maxlen: '8'});
    assert.equal(limit.status.key, 'crack_limit');
    // A salted type checks the limit between candidates, not between users, so it can overshoot by up to (users - 1).
    assert.ok(Number(limit.outputs.hashcount) >= 1000 && Number(limit.outputs.hashcount) < 1000 + 3);
});

test('bcrypt is salted per user and its digest is kept case-sensitive, unlike the other hash types', () => {
    const digest = HASH_TYPES.bcrypt.hash('dragon', 'aaaaaaaaaaaaaaaaaaaaaa');
    assert.notEqual(digest, HASH_TYPES.bcrypt.hash('dragon', 'bbbbbbbbbbbbbbbbbbbbbb'));
    const entries = parseEntries(`alice:aaaaaaaaaaaaaaaaaaaaaa:${digest}`, true, true);
    assert.equal(crack({type: 'bcrypt', entries, dictionary: true, rules: {}, charset: '', maxLength: 1}).found.length, 1);
    const wrongCase = parseEntries(`alice:aaaaaaaaaaaaaaaaaaaaaa:${digest.toUpperCase()}`, true, true);
    assert.equal(crack({type: 'bcrypt', entries: wrongCase, dictionary: true, rules: {}, charset: '', maxLength: 1})
        .found.length, 0);
});

test('the access matrix: full rights are too much, the right rights are accepted', async() => {
    const start = await run('access-matrix');
    assert.deepEqual([start.status.key, start.status.a], ['access_excess', 22]);
    const right = [
        'teacher: grades=m, exams=m, site=r, mail=m', 'student: site=r, mail=m', 'secretary: grades=r, site=m, mail=m',
        'admin: site=f, backup=f, mail=f', 'guest: site=r',
    ].join('\n');
    const ok = await run('access-matrix', {matrix: right});
    assert.equal(ok.status.key, 'access_ok');
    assert.ok(ok.outputs.acl.includes('grades: teacher=m, secretary=r'));
    assert.ok(ok.outputs.caps.includes('guest: site=r'));
    const less = await run('access-matrix', {matrix: right.replace('guest: site=r', 'guest: ')});
    assert.deepEqual([less.status.key, less.status.a], ['access_missing', 1]);
    assert.deepEqual(parseMatrix('hacker: site=r').error, 'hacker');
    assert.deepEqual(parseMatrix('guest: site=x').error, 'site=x');
    assert.deepEqual(compareMatrix(parseMatrix('guest: backup=m').matrix).excess, ['guest backup: m > -']);
});

test('HMAC-MD5 matches the RFC 2202 vector', () => {
    const key = new Uint8Array(16).fill(0x0b);
    assert.equal(hex(hmacMd5(key, utf8('Hi There'))), '9294727a3638bb1c13f48ef8158bfc9d');
});

test('NetNTLMv2 captures verify with the right password and match an independent computation', async() => {
    const line = captureLine('alice', 'CORP', 'password', '1122334455667788', '0101000000000000aabb');
    assert.equal(line.split(':')[4], 'f3cc69387bb10cd2dbe336bcb329a0d1');
    assert.equal(parseCaptures('alice:x:CORP:1122334455667788:ab:cd'), null);
    assert.equal(parseCaptures('alice::CORP:11:ab:cd'), null);
    assert.equal(parseCaptures(line).length, 1);
});

test('the Responder exercise cracks the weak captures and leaves the strong one', async() => {
    const r = await run('responder-netntlmv2');
    assert.ok(r.outputs.results.includes('jmilic: ?'));
    assert.ok(r.outputs.results.includes('pjovanovic: qwerty'));
    assert.ok(r.outputs.results.includes('svc_sql: ?'));
    const rules = await run('responder-netntlmv2', {rule_cap: true, rule_digits: true});
    assert.ok(rules.outputs.results.includes('jmilic: Summer2024'));
    assert.equal(rules.status.key, 'crack_some');
});

test('the two-factor exercise: only the security key withstands every attack, push gives way to fatigue', async() => {
    const push = await run('mfa-push');
    assert.equal(push.status.key, 'mfa_some');
    assert.equal(push.status.a, 3);
    assert.ok(push.outputs.results.includes('mfa_attack_fatigue: mfa_falls'));
    assert.equal((await run('mfa-push', {method: 'fido'})).status.key, 'mfa_all');
    assert.equal((await run('mfa-push', {method: 'pushnum'})).status.a, 2);
});
