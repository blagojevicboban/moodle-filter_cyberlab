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
 * Tests of the simulated web vulnerabilities.
 *
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {
    isParameterized, login, search, escapeHtml, escapesOutput, scriptVectors, cspBlocksInline, signToken, decodeToken, buildToken,
    crackSecret, serverCheck, verifiesToken, fetchInvoice, checksOwner, parseCookie,
} from '../../amd/src/lib/appsec-lazy.js';

test('login works normally and is bypassed by injection, not by a prepared statement', () => {
    assert.equal(login('alice', 'wonderland', false).result.rows.length, 1);
    assert.equal(login('alice', 'wrong', false).result.rows.length, 0);
    assert.equal(login("admin' --", '', false).result.rows[0][1], 'admin');
    assert.ok(login("' OR '1'='1' -- ", '', false).result.rows.length > 1);
    assert.equal(login("admin' --", '', true).result.rows.length, 0);
    assert.equal(login('alice', 'wonderland', true).result.rows.length, 1);
});

test('union search leaks the users table, a prepared statement does not', () => {
    const attack = "zzz' UNION SELECT name, password FROM users -- ";
    assert.deepEqual(search(attack, false).result.rows.map((r) => r[1]).sort(), ['S3cr3t!x', 'builder', 'wonderland']);
    assert.equal(search(attack, true).result.rows.length, 0);
    assert.equal(search('pen', true).result.rows.length, 1);
});

test('isParameterized tells vulnerable from fixed code', () => {
    assert.equal(isParameterized('const sql = "SELECT * FROM users WHERE name = \'" + username + "\'";'), false);
    assert.equal(isParameterized('db.query("SELECT * FROM users WHERE name = ? AND password = ?", [username, password]);'), true);
    assert.equal(isParameterized('db.query(`SELECT * FROM users WHERE name = \'${username}\'`)'), false);
});

test('XSS helpers', () => {
    assert.equal(escapeHtml('<b a="1">&\''), '&lt;b a=&quot;1&quot;&gt;&amp;&#39;');
    assert.deepEqual(scriptVectors('<p>Hi</p><script>alert(1)</script>'), ['script']);
    assert.deepEqual(scriptVectors('<img src=x onerror=alert(1)>'), ['handler']);
    assert.deepEqual(scriptVectors('<a href="javascript:alert(1)">x</a>'), ['js_url']);
    assert.deepEqual(scriptVectors(escapeHtml('<script>alert(1)</script>')), []);
    assert.equal(escapesOutput('const html = "<p>" + escapeHtml(q) + "</p>";'), true);
    assert.equal(escapesOutput('const html = "<p>" + q + "</p>";'), false);
});

test('CSP blocks injected inline script unless unsafe-inline is in force', () => {
    assert.equal(cspBlocksInline("default-src 'self'"), true);
    assert.equal(cspBlocksInline("script-src 'self'; img-src *"), true);
    assert.equal(cspBlocksInline("script-src 'self' 'unsafe-inline'"), false);
    assert.equal(cspBlocksInline("script-src 'nonce-abc123'"), true);
    assert.equal(cspBlocksInline("script-src 'nonce-abc123' 'unsafe-inline'"), true);
    assert.equal(cspBlocksInline("Content-Security-Policy: script-src 'self'"), true);
    assert.equal(cspBlocksInline("img-src 'self'"), false);
    assert.equal(cspBlocksInline(''), false);
});

test('JWT: sign, decode, crack a weak secret, alg none and the fix', async() => {
    const header = {alg: 'HS256', typ: 'JWT'};
    const token = await signToken(header, {sub: 'alice', role: 'user'}, 'secret123');
    assert.deepEqual(decodeToken(token).payload, {sub: 'alice', role: 'user'});
    assert.equal(await crackSecret(token), 'secret123');
    assert.equal(await crackSecret(await signToken(header, {sub: 'a'}, 'x7!Qm9#long-random')), null);
    assert.equal((await serverCheck(token, 'secret123', false)).accepted, true);
    assert.equal((await serverCheck(token, 'other', false)).accepted, false);
    const forged = buildToken({alg: 'none', typ: 'JWT'}, {sub: 'alice', role: 'admin'}, '');
    assert.deepEqual((await serverCheck(forged, 'secret123', false)).claims, {sub: 'alice', role: 'admin'});
    assert.equal((await serverCheck(forged, 'secret123', true)).accepted, false);
    assert.equal(decodeToken('not.a.jwt'), null);
    assert.equal(decodeToken('a.b'), null);
});

test('verifiesToken wants verify with a fixed algorithm list and no none', () => {
    assert.equal(verifiesToken("const claims = jwt.verify(token, secret, {algorithms: ['HS256']});"), true);
    assert.equal(verifiesToken('const claims = jwt.verify(token, secret);'), false);
    assert.equal(verifiesToken("if (header.alg === 'none') return payload;"), false);
});

test('IDOR: any invoice is readable until the owner is checked', () => {
    assert.equal(fetchInvoice('alice', 102, false).status, 200);
    assert.equal(fetchInvoice('alice', 102, true).status, 403);
    assert.equal(fetchInvoice('alice', 101, true).status, 200);
    assert.equal(fetchInvoice('alice', 999, true).status, 404);
    assert.equal(checksOwner('if (invoice.owner !== user) return 403;'), true);
    assert.equal(checksOwner('if (!invoice || user !== invoice.owner) {\n  throw new Error("403");\n}\nreturn invoice;'), true);
    assert.equal(checksOwner('if (user === invoice.owner) { return invoice; }'), true);
    assert.equal(checksOwner('if (invoice.owner !== user) return invoice;'), false);
    assert.equal(checksOwner('return invoice.owner !== user ? invoice : null;'), false);
    assert.equal(checksOwner('const invoice = db.invoices.find((i) => i.id === id);\nreturn invoice;'), false);
    assert.equal(checksOwner('return invoice.owner === user ? invoice : null;'), true);
});

test('cookie attributes are read', () => {
    assert.deepEqual(parseCookie('Set-Cookie: sid=abc; Path=/'), {name: 'sid', httpOnly: false, secure: false, sameSite: ''});
    assert.deepEqual(parseCookie('sid=abc; Secure; HttpOnly; SameSite=Strict'), {name: 'sid', httpOnly: true, secure: true, sameSite: 'strict'});
    assert.equal(parseCookie('nonsense'), null);
});
