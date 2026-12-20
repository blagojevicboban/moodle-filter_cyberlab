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
 * AES encryption for teaching (FIPS 197): every step of every round can be shown, and ECB and CBC with PKCS#7 padding.
 * WebCrypto has no ECB and shows no rounds, so this is an own implementation. It is not meant to protect anything.
 *
 * @module     filter_cyberlab/lib/aes-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

/* eslint-disable no-bitwise */

/**
 * Multiplication in GF(2^8) with the AES polynomial.
 *
 * @param {number} a
 * @param {number} b
 * @returns {number}
 */
export const gmul = (a, b) => {
    let out = 0;
    for (let i = 0; i < 8; i++) {
        if (b & 1) {
            out ^= a;
        }
        a = ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 0xff;
        b >>= 1;
    }
    return out;
};

const rotl8 = (x, n) => ((x << n) | (x >> (8 - n))) & 0xff;

/** The substitution box: the inverse in GF(2^8) followed by the affine map. */
export const SBOX = (() => {
    const inverse = new Array(256).fill(0);
    for (let a = 1; a < 256; a++) {
        for (let b = 1; b < 256; b++) {
            if (gmul(a, b) === 1) {
                inverse[a] = b;
                break;
            }
        }
    }
    return inverse.map((x) => x ^ rotl8(x, 1) ^ rotl8(x, 2) ^ rotl8(x, 3) ^ rotl8(x, 4) ^ 0x63);
})();

/** Block size in bytes. */
export const BLOCK = 16;

/**
 * The round keys of a key of 16, 24 or 32 bytes.
 *
 * @param {Uint8Array} key
 * @returns {Uint8Array[]} Nr + 1 round keys of 16 bytes
 */
export const roundKeys = (key) => {
    const nk = key.length / 4;
    if (![4, 6, 8].includes(nk)) {
        throw new Error('AES key length');
    }
    const rounds = nk + 6;
    const words = [];
    for (let i = 0; i < nk; i++) {
        words.push(Array.from(key.slice(4 * i, 4 * i + 4)));
    }
    let rcon = 1;
    for (let i = nk; i < 4 * (rounds + 1); i++) {
        let t = words[i - 1].slice();
        if (i % nk === 0) {
            t = [SBOX[t[1]] ^ rcon, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]];
            rcon = gmul(rcon, 2);
        } else if (nk > 6 && i % nk === 4) {
            t = t.map((b) => SBOX[b]);
        }
        words.push(words[i - nk].map((b, j) => b ^ t[j]));
    }
    return Array.from({length: rounds + 1}, (v, r) => Uint8Array.from(words.slice(4 * r, 4 * r + 4).flat()));
};

const subBytes = (s) => s.map((b) => SBOX[b]);

// The state is stored column by column: byte i is in row i % 4 and column floor(i / 4).
const shiftRows = (s) => s.map((b, i) => s[(i + 4 * (i % 4)) % 16]);

const mixColumns = (s) => {
    const out = new Uint8Array(16);
    for (let c = 0; c < 16; c += 4) {
        for (let r = 0; r < 4; r++) {
            out[c + r] = gmul(s[c + r], 2) ^ gmul(s[c + (r + 1) % 4], 3) ^ s[c + (r + 2) % 4] ^ s[c + (r + 3) % 4];
        }
    }
    return out;
};

const addRoundKey = (s, k) => s.map((b, i) => b ^ k[i]);

/**
 * Encrypt one block and record every step.
 *
 * @param {Uint8Array} block 16 bytes
 * @param {Uint8Array[]} keys round keys
 * @param {function(number, string, Uint8Array)=} note called with round, step name and the state after the step
 * @returns {Uint8Array}
 */
export const encryptBlock = (block, keys, note = null) => {
    const rounds = keys.length - 1;
    const record = (round, step, state) => {
        if (note) {
            note(round, step, state);
        }
        return state;
    };
    let s = record(0, 'input', Uint8Array.from(block));
    s = record(0, 'addroundkey', addRoundKey(s, keys[0]));
    for (let r = 1; r <= rounds; r++) {
        s = record(r, 'subbytes', subBytes(s));
        s = record(r, 'shiftrows', shiftRows(s));
        if (r < rounds) {
            s = record(r, 'mixcolumns', mixColumns(s));
        }
        s = record(r, 'addroundkey', addRoundKey(s, keys[r]));
    }
    return s;
};

/**
 * Add PKCS#7 padding: n bytes of value n, a whole block when the length is already a multiple of 16.
 *
 * @param {Uint8Array} data
 * @returns {Uint8Array}
 */
export const pad = (data) => {
    const n = BLOCK - (data.length % BLOCK);
    const out = new Uint8Array(data.length + n).fill(n);
    out.set(data);
    return out;
};

/**
 * Encrypt whole blocks in ECB mode, or in CBC mode when an initialisation vector is given.
 *
 * @param {Uint8Array} data length a multiple of 16
 * @param {Uint8Array} key
 * @param {Uint8Array|null} iv
 * @returns {Uint8Array}
 */
export const encryptBlocks = (data, key, iv = null) => {
    const keys = roundKeys(key);
    const out = new Uint8Array(data.length);
    let previous = iv;
    for (let at = 0; at < data.length; at += BLOCK) {
        let block = data.slice(at, at + BLOCK);
        if (previous) {
            block = addRoundKey(block, previous);
        }
        const cipher = encryptBlock(block, keys);
        out.set(cipher, at);
        previous = iv ? cipher : null;
    }
    return out;
};
