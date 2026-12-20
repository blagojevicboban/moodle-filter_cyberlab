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
 * Tests of the simulated logs, the header analysis and the payload decoder.
 *
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {ATTACKER, LOGS, filterLines, topAddresses, analyzeHeaders, decodeAs, decodeAuto} from '../../amd/src/lib/forensics-lazy.js';

test('the logs are deterministic and every log names its attacker most often', () => {
    for (const [id, make] of Object.entries(LOGS)) {
        assert.equal(make(), make(), id);
        const lines = make().split('\n');
        assert.ok(lines.length >= 40, id);
        const attacker = {ssh: ATTACKER.ssh, firewall: ATTACKER.scan, access: ATTACKER.web, dns: ATTACKER.dns}[id];
        assert.equal(topAddresses(lines, 1)[0][0], attacker, id);
    }
});

test('the ssh log shows many failures and then a login as root from the attacker', () => {
    const lines = LOGS.ssh().split('\n');
    assert.equal(filterLines(LOGS.ssh(), `Failed password.*${ATTACKER.ssh}`).length, 34);
    const accepted = lines.findIndex((l) => l.includes(`Accepted password for root from ${ATTACKER.ssh}`));
    assert.ok(accepted > 30);
});

test('the firewall log holds a scan of more than seventy ports from one address', () => {
    const dropped = filterLines(LOGS.firewall(), `DROP.*SRC=${ATTACKER.scan}`);
    assert.equal(dropped.length, 75);
    assert.equal(new Set(dropped.map((l) => /DPT=(\d+)/.exec(l)[1])).size, 75);
});

test('the access log shows the attack requests of one scanner', () => {
    const own = filterLines(LOGS.access(), ATTACKER.web);
    assert.equal(own.length, 10);
    assert.ok(own.some((l) => l.includes('UNION SELECT')));
    assert.ok(own.some((l) => l.includes('etc/passwd')));
});

test('the dns log holds long encoded names sent to one domain', () => {
    const tunnel = filterLines(LOGS.dns(), 'evil-cdn');
    assert.equal(tunnel.length, 30);
    assert.ok(tunnel.every((l) => /[0-9a-f]{48}\.t\.evil-cdn/.test(l)));
});

test('filterLines uses a regular expression, falls back to plain text and keeps all lines for an empty query', () => {
    const text = 'a 1\nb (2\nc 3';
    assert.equal(filterLines(text, '').length, 3);
    assert.deepEqual(filterLines(text, '^[ab]'), ['a 1', 'b (2']);
    assert.deepEqual(filterLines(text, '(2'), ['b (2']);
    assert.deepEqual(filterLines(text, 'C'), ['c 3']);
});

test('topAddresses counts the first address of each line and breaks ties by the address', () => {
    assert.deepEqual(topAddresses(['x 1.1.1.1', 'y 2.2.2.2', 'z 1.1.1.1', 'no ip', 'w 3.3.3.3'], 2), [['1.1.1.1', 2], ['2.2.2.2', 1]]);
});

const GOOD = [
    'Strict-Transport-Security: max-age=31536000; includeSubDomains',
    "Content-Security-Policy: default-src 'self'",
    'X-Frame-Options: DENY',
    'X-Content-Type-Options: nosniff',
    'Referrer-Policy: no-referrer',
    'Server: web',
].join('\n');

test('analyzeHeaders accepts a hardened response', () => {
    assert.ok(analyzeHeaders(GOOD).every((r) => r.ok));
});

test('analyzeHeaders flags each weakness on its own', () => {
    const weak = (drop, add = '') => analyzeHeaders(GOOD.split('\n').filter((l) => !l.startsWith(drop)).concat(add ? [add] : []).join('\n'));
    const bad = (rows) => rows.filter((r) => !r.ok).map((r) => r.id);
    assert.deepEqual(bad(weak('Strict-Transport-Security')), ['hsts']);
    assert.deepEqual(bad(weak('Strict-Transport-Security', 'Strict-Transport-Security: max-age=300')), ['hsts']);
    assert.deepEqual(bad(weak('Content-Security-Policy', "Content-Security-Policy: script-src 'unsafe-inline'")), ['csp']);
    assert.deepEqual(bad(weak('X-Frame-Options')), ['frame']);
    assert.deepEqual(bad(weak('X-Content-Type-Options')), ['nosniff']);
    assert.deepEqual(bad(weak('Referrer-Policy')), ['referrer']);
    assert.deepEqual(bad(weak('Server', 'Server: Apache/2.4.49')), ['server']);
    assert.deepEqual(bad(weak('Server', 'X-Powered-By: PHP/8.2')), ['server']);
    assert.equal(analyzeHeaders('').filter((r) => r.ok).length, 1);
});

test('a frame-ancestors directive also protects against framing', () => {
    const text = GOOD.replace('X-Frame-Options: DENY\n', '').replace("default-src 'self'", "default-src 'self'; frame-ancestors 'none'");
    assert.ok(analyzeHeaders(text).find((r) => r.id === 'frame').ok);
});

test('decodeAs decodes base64, base64url, hex and url encoding and refuses text that does not fit', () => {
    assert.equal(decodeAs('SGVsbG8=', 'base64'), 'Hello');
    assert.equal(decodeAs('SGVsbG8', 'base64'), 'Hello');
    assert.equal(decodeAs('PDw_Pj4', 'base64'), '<<?>>');
    assert.equal(decodeAs('0x48656c6c6f', 'hex'), 'Hello');
    assert.equal(decodeAs('48 65 6c 6c 6f', 'hex'), 'Hello');
    assert.equal(decodeAs('%2E%2E%2Fetc+x', 'url'), '../etc x');
    assert.equal(decodeAs('Hello', 'url'), null);
    assert.equal(decodeAs('xyz', 'hex'), null);
    assert.equal(decodeAs('not base64!', 'base64'), null);
    assert.equal(decodeAs('/w==', 'base64'), null);
});

test('decodeAuto peels several layers of the payload of the preset', () => {
    const payload = btoa('%2E%2E%2F%2E%2E%2Fetc%2Fpasswd');
    assert.deepEqual(decodeAuto(payload), {layers: ['base64', 'url'], text: '../../etc/passwd'});
    assert.deepEqual(decodeAuto('plain text'), {layers: [], text: 'plain text'});
});
