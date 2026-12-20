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
 * Fast synchronous MD4, MD5 and SHA-256 for the password cracking exercise, which has to try hundreds of thousands of
 * candidates (WebCrypto is asynchronous and too slow for that). MD4 is the hash inside NTLM.
 *
 * @module     filter_cyberlab/lib/hashes-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

/* eslint-disable no-bitwise */

const rotl = (x, n) => (x << n) | (x >>> (32 - n));

const hexWords = (words, littleEndian) => {
    const out = new DataView(new ArrayBuffer(words.length * 4));
    words.forEach((v, i) => out.setUint32(4 * i, v >>> 0, littleEndian));
    return Array.from(new Uint8Array(out.buffer), (b) => b.toString(16).padStart(2, '0')).join('');
};

/**
 * Pad a message as MD4, MD5 and SHA-2 do: 0x80, zeros and the length in bits (little or big endian).
 *
 * @param {Uint8Array} bytes
 * @param {boolean} littleEndian
 * @returns {DataView}
 */
const pad = (bytes, littleEndian) => {
    const padded = new Uint8Array(((bytes.length + 72) >> 6) << 6);
    padded.set(bytes);
    padded[bytes.length] = 0x80;
    const view = new DataView(padded.buffer);
    const bits = bytes.length * 8;
    view.setUint32(padded.length - (littleEndian ? 8 : 4), bits >>> 0, littleEndian);
    view.setUint32(padded.length - (littleEndian ? 4 : 8), Math.floor(bits / 4294967296), littleEndian);
    return view;
};

/**
 * Encode text as UTF-16 little endian (the form NTLM hashes).
 *
 * @param {string} text
 * @returns {Uint8Array}
 */
export const utf16le = (text) => {
    const out = new Uint8Array(text.length * 2);
    for (let i = 0; i < text.length; i++) {
        const c = text.charCodeAt(i);
        out[2 * i] = c & 0xff;
        out[2 * i + 1] = c >> 8;
    }
    return out;
};

/**
 * MD4 (RFC 1320).
 *
 * @param {Uint8Array} bytes
 * @returns {string} 32 hexadecimal digits
 */
export const md4 = (bytes) => {
    const view = pad(bytes, true);
    let [a, b, c, d] = [0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476];
    const x = new Array(16);
    for (let block = 0; block < view.byteLength; block += 64) {
        for (let i = 0; i < 16; i++) {
            x[i] = view.getUint32(block + 4 * i, true);
        }
        const [a0, b0, c0, d0] = [a, b, c, d];
        const r1 = [3, 7, 11, 19];
        for (let i = 0; i < 16; i++) {
            const t = (a + ((b & c) | (~b & d)) + x[i]) | 0;
            [a, b, c, d] = [d, rotl(t, r1[i % 4]), b, c];
        }
        const r2 = [3, 5, 9, 13];
        for (let i = 0; i < 16; i++) {
            const k = (i % 4) * 4 + (i >> 2);
            const t = (a + ((b & c) | (b & d) | (c & d)) + x[k] + 0x5a827999) | 0;
            [a, b, c, d] = [d, rotl(t, r2[i % 4]), b, c];
        }
        const r3 = [3, 9, 11, 15];
        const order = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
        for (let i = 0; i < 16; i++) {
            const t = (a + (b ^ c ^ d) + x[order[i]] + 0x6ed9eba1) | 0;
            [a, b, c, d] = [d, rotl(t, r3[i % 4]), b, c];
        }
        a = (a + a0) | 0;
        b = (b + b0) | 0;
        c = (c + c0) | 0;
        d = (d + d0) | 0;
    }
    return hexWords([a, b, c, d], true);
};

const MD5_SHIFTS = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
const MD5_K = Array.from({length: 64}, (v, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) | 0);

/**
 * MD5 (RFC 1321), with the constants computed once.
 *
 * @param {Uint8Array} bytes
 * @returns {string} 32 hexadecimal digits
 */
export const md5 = (bytes) => {
    const view = pad(bytes, true);
    let [h0, h1, h2, h3] = [0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476];
    const x = new Array(16);
    for (let block = 0; block < view.byteLength; block += 64) {
        for (let i = 0; i < 16; i++) {
            x[i] = view.getUint32(block + 4 * i, true);
        }
        let [a, b, c, d] = [h0, h1, h2, h3];
        for (let i = 0; i < 64; i++) {
            let f;
            let g;
            if (i < 16) {
                f = (b & c) | (~b & d);
                g = i;
            } else if (i < 32) {
                f = (d & b) | (~d & c);
                g = (5 * i + 1) % 16;
            } else if (i < 48) {
                f = b ^ c ^ d;
                g = (3 * i + 5) % 16;
            } else {
                f = c ^ (b | ~d);
                g = (7 * i) % 16;
            }
            const sum = (a + f + MD5_K[i] + x[g]) | 0;
            const s = MD5_SHIFTS[4 * (i >> 4) + (i % 4)];
            [a, d, c, b] = [d, c, b, (b + rotl(sum, s)) | 0];
        }
        h0 = (h0 + a) | 0;
        h1 = (h1 + b) | 0;
        h2 = (h2 + c) | 0;
        h3 = (h3 + d) | 0;
    }
    return hexWords([h0, h1, h2, h3], true);
};

const SHA256_K = (() => {
    const primes = [];
    for (let n = 2; primes.length < 64; n++) {
        if (primes.every((p) => n % p !== 0)) {
            primes.push(n);
        }
    }
    return primes.map((p) => Math.floor((Math.cbrt(p) % 1) * 4294967296) | 0);
})();

const SHA256_H = [2, 3, 5, 7, 11, 13, 17, 19].map((p) => Math.floor((Math.sqrt(p) % 1) * 4294967296) | 0);

const rotr = (x, n) => (x >>> n) | (x << (32 - n));

/**
 * SHA-256 (FIPS 180-4).
 *
 * @param {Uint8Array} bytes
 * @returns {string} 64 hexadecimal digits
 */
export const sha256 = (bytes) => {
    const view = pad(bytes, false);
    const h = SHA256_H.slice();
    const w = new Array(64);
    for (let block = 0; block < view.byteLength; block += 64) {
        for (let i = 0; i < 16; i++) {
            w[i] = view.getUint32(block + 4 * i, false) | 0;
        }
        for (let i = 16; i < 64; i++) {
            const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
            const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
        }
        let [a, b, c, d, e, f, g, hh] = h;
        for (let i = 0; i < 64; i++) {
            const t1 = (hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + SHA256_K[i] + w[i]) | 0;
            const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
            [hh, g, f, e, d, c, b, a] = [g, f, e, (d + t1) | 0, c, b, a, (t1 + t2) | 0];
        }
        [a, b, c, d, e, f, g, hh].forEach((v, i) => {
            h[i] = (h[i] + v) | 0;
        });
    }
    return hexWords(h, false);
};

/**
 * HMAC-MD5 (RFC 2104), the keyed hash of NTLMv2.
 *
 * @param {Uint8Array} key
 * @param {Uint8Array} message
 * @returns {Uint8Array} 16 bytes
 */
export const hmacMd5 = (key, message) => {
    const unhex = (h) => Uint8Array.from(h.match(/../g), (b) => parseInt(b, 16));
    const block = new Uint8Array(64);
    block.set(key.length > 64 ? unhex(md5(key)) : key);
    const inner = Uint8Array.from([...block.map((b) => b ^ 0x36), ...message]);
    return unhex(md5(Uint8Array.from([...block.map((b) => b ^ 0x5c), ...unhex(md5(inner))])));
};
