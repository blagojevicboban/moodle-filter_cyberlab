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
 * Tests of AES, the byte helpers, modular arithmetic and elliptic curves against the real implementations of Node.
 *
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {createCipheriv, createHash, randomBytes} from 'node:crypto';
import {SBOX, gmul, roundKeys, encryptBlocks, pad} from '../../amd/src/lib/aes-lazy.js';
import {md5, rc4, hex, fromHex, toBase64, fromBase64, xor} from '../../amd/src/lib/bytes-lazy.js';
import {powSteps, extendedGcd, smallestDivisor, ulamSpiral, curve, ecdsaSign, ecdsaVerify} from '../../amd/src/lib/numbers-lazy.js';
import {modPow} from '../../amd/src/lib/modern-lazy.js';

test('the S-box and the field multiplication match FIPS 197', () => {
    assert.equal(SBOX[0x00], 0x63);
    assert.equal(SBOX[0x53], 0xed);
    assert.equal(SBOX[0xff], 0x16);
    assert.equal(gmul(0x57, 0x83), 0xc1);
});

test('the FIPS 197 key expansion and the appendix C encryptions', () => {
    const keys = roundKeys(fromHex('2b7e151628aed2a6abf7158809cf4f3c'));
    assert.equal(keys.length, 11);
    assert.equal(hex(keys[10]), 'd014f9a8c9ee2589e13f0cc8b6630ca6');
    const plain = fromHex('00112233445566778899aabbccddeeff');
    const cases = {
        '000102030405060708090a0b0c0d0e0f': '69c4e0d86a7b0430d8cdb78070b4c55a',
        '000102030405060708090a0b0c0d0e0f1011121314151617': 'dda97ca4864cdfe06eaf70a0ec0d7191',
        '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f': '8ea2b7ca516745bfeafc49904b496089',
    };
    for (const [key, cipher] of Object.entries(cases)) {
        assert.equal(hex(encryptBlocks(plain, fromHex(key))), cipher);
    }
    assert.throws(() => roundKeys(new Uint8Array(10)));
});

test('ECB and CBC agree with Node for every key size and length', () => {
    for (const size of [16, 24, 32]) {
        for (const length of [0, 1, 15, 16, 17, 100]) {
            const key = randomBytes(size);
            const iv = randomBytes(16);
            const data = randomBytes(length);
            for (const [name, vector] of [[`aes-${size * 8}-ecb`, null], [`aes-${size * 8}-cbc`, iv]]) {
                const cipher = createCipheriv(name, key, vector);
                const expected = Buffer.concat([cipher.update(data), cipher.final()]);
                assert.equal(hex(encryptBlocks(pad(data), key, vector)), expected.toString('hex'), `${name} ${length}`);
            }
        }
    }
});

test('PKCS#7 padding adds a whole block to a full one', () => {
    assert.equal(pad(new Uint8Array(16)).length, 32);
    assert.equal(pad(new Uint8Array(5))[15], 11);
});

test('MD5 and the hex and Base64 helpers match Node', () => {
    for (const length of [0, 1, 55, 56, 63, 64, 65, 1000]) {
        const data = randomBytes(length);
        assert.equal(md5(data), createHash('md5').update(data).digest('hex'), String(length));
        assert.equal(toBase64(data), data.toString('base64'));
        assert.deepEqual(Buffer.from(fromBase64(data.toString('base64'))), data);
    }
    assert.equal(fromBase64('abc'), null);
    assert.equal(fromBase64('ab!d'), null);
    assert.equal(fromHex('abc'), null);
    assert.deepEqual(Array.from(xor(Uint8Array.of(1, 2, 3), Uint8Array.of(3, 3))), [2, 1]);
});

test('RC4 gives the published test vectors', () => {
    const text = (s) => new TextEncoder().encode(s);
    assert.equal(hex(rc4(text('Key'), text('Plaintext')).output), 'bbf316e8d940af0ad3');
    assert.equal(hex(rc4(text('Wiki'), text('pedia')).output), '1021bf0420');
    assert.equal(hex(rc4(text('Secret'), text('Attack at dawn')).output), '45a01f645fc35b383552544b9bf5');
});

test('square and multiply, extended Euclid and primes', () => {
    for (const [a, b, n] of [[7n, 13n, 40n], [5n, 117n, 19n], [2n, 1000n, 1009n], [3n, 0n, 7n], [9n, 5n, 1n]]) {
        assert.equal(powSteps(a, b, n).result, modPow(a, b, n));
    }
    const e = extendedGcd(240n, 46n);
    assert.equal(e.gcd, 2n);
    assert.equal(240n * e.x + 46n * e.y, 2n);
    assert.equal(smallestDivisor(91n), 7n);
    assert.equal(smallestDivisor(97n), 97n);
});

test('the Ulam spiral starts in the middle and goes counterclockwise', () => {
    assert.deepEqual(ulamSpiral(3), [5, 4, 3, 6, 1, 2, 7, 8, 9]);
    const grid = ulamSpiral(7);
    assert.deepEqual(new Set(grid).size, 49);
    assert.equal(grid[24], 1);
});

test('the elliptic curve group: closure, associativity and the order of the base point', () => {
    const c = curve(97, 1, 4);
    const G = [0, 2];
    assert.ok(c.has(G));
    assert.equal(c.points().length + 1, 89);
    assert.equal(c.order(G), 89);
    assert.equal(c.multiply(89, G), null);
    for (const [i, j, k] of [[1, 2, 3], [5, 17, 30], [40, 41, 42]]) {
        const [P, Q, R] = [i, j, k].map((m) => c.multiply(m, G));
        assert.deepEqual(c.add(c.add(P, Q), R), c.add(P, c.add(Q, R)));
        assert.ok(c.has(c.add(P, Q)));
    }
    assert.deepEqual(c.multiply(7, G), c.add(c.multiply(3, G), c.multiply(4, G)));
    assert.equal(curve(97, 0, 0), null);
    assert.equal(curve(91, 1, 4), null);
    assert.equal(curve(503, 1, 4), null);
});

test('ECDSA verifies its own signatures and refuses other digests', () => {
    const c = curve(97, 1, 4);
    const G = [0, 2];
    const Q = c.multiply(17, G);
    let wrong = 0;
    for (let z = 1; z < 89; z++) {
        const signature = ecdsaSign(c, G, 89, 17, 23, z);
        if (!signature) {
            continue;
        }
        assert.ok(ecdsaVerify(c, G, 89, Q, z, signature), String(z));
        if (ecdsaVerify(c, G, 89, Q, (z % 88) + 1, signature)) {
            wrong++;
        }
    }
    assert.ok(wrong <= 3, String(wrong));
    assert.equal(ecdsaVerify(c, G, 89, Q, 1, {r: 0, s: 1}), false);
});
