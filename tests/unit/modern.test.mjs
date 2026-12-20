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
 * Tests of hashes, RSA and Diffie-Hellman.
 *
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {
    sha256Hex, hmacSha256Hex, differingBits, gcd, modPow, modInverse, isPrime, rsaKey, rsaApply, dhPublic, dhShared,
} from '../../amd/src/lib/modern-lazy.js';

test('sha256 of known inputs', async() => {
    assert.equal(await sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    assert.equal(await sha256Hex(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
});

test('hmac matches RFC 4231 test case 2', async() => {
    assert.equal(await hmacSha256Hex('Jefe', 'what do ya want for nothing?'),
        '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843');
});

test('avalanche: one changed character flips about half of the 256 bits', async() => {
    const bits = differingBits(await sha256Hex('Hello, CyberLab'), await sha256Hex('Hello, CyberLac'));
    assert.ok(bits > 90 && bits < 166, String(bits));
    assert.equal(differingBits('ff', '00'), 8);
    assert.equal(differingBits('abc', 'abc'), 0);
});

test('number theory helpers', () => {
    assert.equal(gcd(12n, 18n), 6n);
    assert.equal(modPow(4n, 13n, 497n), 445n);
    assert.equal(modInverse(7n, 120n), 103n);
    assert.equal(modInverse(4n, 8n), null);
    assert.deepEqual([2n, 97n, 7919n].map(isPrime), [true, true, true]);
    assert.deepEqual([0n, 1n, 91n].map(isPrime), [false, false, false]);
});

test('textbook RSA with p=61, q=53, e=17', () => {
    const k = rsaKey(61n, 53n, 17n);
    assert.deepEqual([k.ok, k.n, k.phi, k.d], [true, 3233n, 3120n, 2753n]);
    const c = rsaApply(65n, 17n, k.n);
    assert.equal(c, 2790n);
    assert.equal(rsaApply(c, k.d, k.n), 65n);
});

test('the plan example p=11, q=13, e=7 gives n=143, phi=120, d=103', () => {
    const k = rsaKey(11n, 13n, 7n);
    assert.deepEqual([k.n, k.phi, k.d], [143n, 120n, 103n]);
});

test('RSA rejects bad input', () => {
    assert.equal(rsaKey(11n, 11n, 7n).error, 'same_primes');
    assert.equal(rsaKey(12n, 13n, 7n).error, 'not_prime');
    assert.equal(rsaKey(11n, 13n, 6n).error, 'bad_exponent');
    assert.equal(rsaKey(1000003n, 13n, 7n).error, 'not_prime');
});

test('Diffie-Hellman: both sides get the same secret', () => {
    const p = 23n;
    const g = 5n;
    const A = dhPublic(g, 6n, p);
    const B = dhPublic(g, 15n, p);
    assert.deepEqual([A, B], [8n, 19n]);
    assert.equal(dhShared(B, 6n, p), 2n);
    assert.equal(dhShared(A, 15n, p), 2n);
});
