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
 * Bytes: hexadecimal and Base64 text, MD5 and the SHA hashes, RC4 and XOR.
 *
 * @module     filter_cyberlab/lib/bytes-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

/* eslint-disable no-bitwise */

/**
 * UTF-8 bytes of a text.
 *
 * @param {string} text
 * @returns {Uint8Array}
 */
export const utf8 = (text) => new TextEncoder().encode(String(text));

/**
 * Hexadecimal text of bytes.
 *
 * @param {Uint8Array} bytes
 * @param {string} separator between two bytes
 * @returns {string}
 */
export const hex = (bytes, separator = '') => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join(separator);

/**
 * Bytes of hexadecimal text; spaces are ignored.
 *
 * @param {string} text
 * @returns {Uint8Array|null} null when it is not hexadecimal
 */
export const fromHex = (text) => {
    const s = String(text).replace(/\s/g, '');
    if (s.length % 2 || /[^0-9a-fA-F]/.test(s)) {
        return null;
    }
    return Uint8Array.from(s.match(/../g) || [], (h) => parseInt(h, 16));
};

/**
 * XOR of two byte arrays, as long as the shorter one.
 *
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {Uint8Array}
 */
export const xor = (a, b) => Uint8Array.from({length: Math.min(a.length, b.length)}, (v, i) => a[i] ^ b[i]);

/**
 * Base64 of the bytes.
 *
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export const toBase64 = (bytes) => btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join(''));

/**
 * Bytes of Base64 text; spaces and line breaks are ignored.
 *
 * @param {string} text
 * @returns {Uint8Array|null} null when it is not Base64
 */
export const fromBase64 = (text) => {
    const s = String(text).replace(/\s/g, '');
    if (s.length % 4 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) {
        return null;
    }
    return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
};

const MD5_SHIFTS = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];

/**
 * One MD5 round function and the index of the message word it reads.
 *
 * @param {number} i step 0 to 63
 * @param {number} b
 * @param {number} c
 * @param {number} d
 * @returns {number[]} [value, word index]
 */
const md5Mix = (i, b, c, d) => {
    if (i < 16) {
        return [(b & c) | (~b & d), i];
    }
    if (i < 32) {
        return [(d & b) | (~d & c), (5 * i + 1) % 16];
    }
    if (i < 48) {
        return [b ^ c ^ d, (3 * i + 5) % 16];
    }
    return [c ^ (b | ~d), (7 * i) % 16];
};

/**
 * MD5 of bytes (RFC 1321). Broken: shown only to compare hashes.
 *
 * @param {Uint8Array} bytes
 * @returns {string} 32 hexadecimal digits
 */
export const md5 = (bytes) => {
    const padded = new Uint8Array(((bytes.length + 72) >> 6) << 6);
    padded.set(bytes);
    padded[bytes.length] = 0x80;
    const view = new DataView(padded.buffer);
    view.setUint32(padded.length - 8, (bytes.length * 8) >>> 0, true);
    view.setUint32(padded.length - 4, Math.floor(bytes.length / 0x20000000), true);
    const h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    for (let block = 0; block < padded.length; block += 64) {
        let [a, b, c, d] = h;
        for (let i = 0; i < 64; i++) {
            const [f, g] = md5Mix(i, b, c, d);
            const k = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296);
            const sum = (a + f + k + view.getUint32(block + 4 * g, true)) | 0;
            const s = MD5_SHIFTS[4 * (i >> 4) + (i % 4)];
            [a, d, c, b] = [d, c, b, (b + ((sum << s) | (sum >>> (32 - s)))) | 0];
        }
        [a, b, c, d].forEach((v, i) => {
            h[i] = (h[i] + v) | 0;
        });
    }
    const out = new DataView(new ArrayBuffer(16));
    h.forEach((v, i) => out.setUint32(4 * i, v >>> 0, true));
    return hex(new Uint8Array(out.buffer));
};

/**
 * SHA-1, SHA-256 or SHA-512 of bytes.
 *
 * @param {string} name 'SHA-1', 'SHA-256' or 'SHA-512'
 * @param {Uint8Array} bytes
 * @returns {Promise<string>}
 */
export const sha = async(name, bytes) => hex(new Uint8Array(await crypto.subtle.digest(name, bytes)));

/**
 * RC4 with every step recorded. Broken: a toy to show what a stream cipher does.
 *
 * @param {Uint8Array} key 1 to 256 bytes
 * @param {Uint8Array} data
 * @returns {{state: number[], steps: {i: number, j: number, k: number}[], keystream: Uint8Array, output: Uint8Array}}
 *   state is the permutation after the key scheduling
 */
export const rc4 = (key, data) => {
    const s = Array.from({length: 256}, (v, i) => i);
    const swap = (a, b) => {
        [s[a], s[b]] = [s[b], s[a]];
    };
    for (let i = 0, j = 0; i < 256; i++) {
        j = (j + s[i] + key[i % key.length]) % 256;
        swap(i, j);
    }
    const state = s.slice();
    const steps = [];
    const keystream = new Uint8Array(data.length);
    for (let n = 0, i = 0, j = 0; n < data.length; n++) {
        i = (i + 1) % 256;
        j = (j + s[i]) % 256;
        swap(i, j);
        keystream[n] = s[(s[i] + s[j]) % 256];
        steps.push({i, j, k: keystream[n]});
    }
    return {state, steps, keystream, output: xor(data, keystream)};
};
