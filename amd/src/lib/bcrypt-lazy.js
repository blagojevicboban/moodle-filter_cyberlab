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
 * bcrypt (Blowfish-based password hashing, Provos & Mazières), for the crack exercise: slow by design, unlike
 * MD5/NTLM/SHA-256, so the classroom cost stays low (4) while the task explains that real deployments use 10-12+.
 *
 * The Blowfish P-array and S-boxes are not a copied table: they are the hexadecimal digits of pi, which is how the
 * cipher itself defines them, computed here with a Machin-formula arctangent series on BigInt. The known first
 * words (0x243f6a88, 0x85a308d3, ...) are the standard check that the computation is right.
 *
 * @module     filter_cyberlab/lib/bcrypt-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

/* eslint-disable no-bitwise */

/**
 * arctan(1/x), scaled by `scale` and truncated to an integer.
 *
 * @param {number} x
 * @param {bigint} scale a power of two
 * @returns {bigint}
 */
const arctanInv = (x, scale) => {
    let term = scale / BigInt(x);
    let sum = term;
    let sign = -1n;
    let k = 1n;
    const x2 = BigInt(x * x);
    while (term > 0n) {
        term /= x2;
        sum += sign * (term / (2n * k + 1n));
        sign = -sign;
        k += 1n;
    }
    return sum;
};

/**
 * The first `nHex` hexadecimal digits of pi's fractional part, via Machin's formula pi = 16*arctan(1/5) - 4*arctan(1/239).
 *
 * @param {number} nHex
 * @returns {string}
 */
const piHexDigits = (nHex) => {
    const bits = BigInt(nHex * 4);
    const guard = 64n;
    const scale = 1n << (bits + guard);
    const pi = (16n * arctanInv(5, scale) - 4n * arctanInv(239, scale)) >> guard;
    return (pi & ((1n << bits) - 1n)).toString(16).padStart(nHex, '0');
};

const initState = () => {
    const words = [];
    const hex = piHexDigits((18 + 1024) * 8);
    for (let i = 0; i < hex.length; i += 8) {
        words.push(parseInt(hex.slice(i, i + 8), 16) | 0);
    }
    return {
        P: words.slice(0, 18),
        S: [words.slice(18, 274), words.slice(274, 530), words.slice(530, 786), words.slice(786, 1042)],
    };
};

// Computed once: the standard Blowfish constants (the digits of pi), shared by every call.
let ORIGIN = null;

const makeState = () => {
    if (ORIGIN === null) {
        ORIGIN = initState();
    }
    return {P: ORIGIN.P.slice(), S: ORIGIN.S.map((box) => box.slice())};
};

/**
 * One 64-bit Blowfish encryption, in place.
 *
 * @param {{P: number[], S: number[][]}} state
 * @param {number[]} lr two 32-bit words
 * @param {number} off index of the left word in lr
 */
const encipher = (state, lr, off) => {
    const {P, S} = state;
    let l = lr[off] | 0;
    let r = lr[off + 1] | 0;
    l ^= P[0];
    for (let i = 0; i <= 14;) {
        let n = S[0][(l >>> 24) & 0xff];
        n = (n + S[1][(l >>> 16) & 0xff]) | 0;
        n ^= S[2][(l >>> 8) & 0xff];
        n = (n + S[3][l & 0xff]) | 0;
        r ^= n ^ P[++i];
        n = S[0][(r >>> 24) & 0xff];
        n = (n + S[1][(r >>> 16) & 0xff]) | 0;
        n ^= S[2][(r >>> 8) & 0xff];
        n = (n + S[3][r & 0xff]) | 0;
        l ^= n ^ P[++i];
    }
    lr[off] = r ^ P[17];
    lr[off + 1] = l;
};

/**
 * Read the next big-endian 32-bit word from `data`, cycling over it; `box[0]` holds the running offset.
 *
 * @param {Uint8Array} data
 * @param {number[]} box one-element offset holder
 * @returns {number}
 */
const streamWord = (data, box) => {
    let word = 0;
    for (let i = 0; i < 4; i++) {
        word = (word << 8) | data[box[0]];
        box[0] = (box[0] + 1) % data.length;
    }
    return word | 0;
};

/**
 * Blowfish's ExpandKey: XOR the key into P, then re-derive P and the S-boxes by self-encryption, mixing in `salt`
 * too when one is given (EksBlowfish's salted variant).
 *
 * @param {{P: number[], S: number[][]}} state
 * @param {Uint8Array} key
 * @param {Uint8Array|null} salt
 */
const expandKey = (state, key, salt) => {
    const kbox = [0];
    for (let i = 0; i < 18; i++) {
        state.P[i] ^= streamWord(key, kbox);
    }
    const lr = [0, 0];
    const sbox = [0];
    const mix = () => {
        if (salt !== null) {
            lr[0] ^= streamWord(salt, sbox);
            lr[1] ^= streamWord(salt, sbox);
        }
        encipher(state, lr, 0);
    };
    for (let i = 0; i < 18; i += 2) {
        mix();
        state.P[i] = lr[0];
        state.P[i + 1] = lr[1];
    }
    for (let box = 0; box < 4; box++) {
        for (let i = 0; i < 256; i += 2) {
            mix();
            state.S[box][i] = lr[0];
            state.S[box][i + 1] = lr[1];
        }
    }
};

/**
 * EksBlowfishSetup: the slow part of bcrypt, repeated 2^cost times.
 *
 * @param {number} cost
 * @param {Uint8Array} salt16 bytes
 * @param {Uint8Array} key password bytes, null-terminated
 * @returns {{P: number[], S: number[][]}}
 */
const eksBlowfishSetup = (cost, salt16, key) => {
    const state = makeState();
    expandKey(state, key, salt16);
    for (let i = 0, rounds = 1 << cost; i < rounds; i++) {
        expandKey(state, key, null);
        expandKey(state, salt16, null);
    }
    return state;
};

// Bcrypt's own base64 alphabet: not the same order as RFC 4648.
const B64 = './ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

/**
 * Decode a bcrypt-base64 string to exactly `nbytes` bytes.
 *
 * @param {string} text
 * @param {number} nbytes
 * @returns {Uint8Array}
 */
export const bcryptBase64Decode = (text, nbytes) => {
    const out = new Uint8Array(nbytes);
    let acc = 0;
    let bits = 0;
    let pos = 0;
    for (const ch of String(text)) {
        const v = B64.indexOf(ch);
        if (v < 0 || pos === nbytes) {
            break;
        }
        acc = (acc << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[pos++] = (acc >> bits) & 0xff;
        }
    }
    return out;
};

const bcryptBase64Encode = (bytes) => {
    let out = '';
    let acc = 0;
    let bits = 0;
    for (const byte of bytes) {
        acc = (acc << 8) | byte;
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            out += B64[(acc >> bits) & 0x3f];
        }
    }
    if (bits > 0) {
        out += B64[(acc << (6 - bits)) & 0x3f];
    }
    return out;
};

// "OrpheanBeholderScryDoubt", the fixed text bcrypt encrypts 64 times to make its output.
const CTEXT = [0x4f727068, 0x65616e42, 0x65686f6c, 0x64657253, 0x63727944, 0x6f756274];

/**
 * The 31-character digest of a bcrypt hash (the part after the cost and the salt).
 *
 * @param {string} password at most the first 72 bytes count, as real bcrypt does
 * @param {string} saltB64 22 bcrypt-base64 characters (the 16-byte salt)
 * @param {number} cost
 * @returns {string}
 */
export const bcryptDigest = (password, saltB64, cost) => {
    let bytes = Array.from(new TextEncoder().encode(String(password)));
    if (bytes.length > 72) {
        bytes = bytes.slice(0, 72);
    }
    bytes.push(0); // The null terminator is part of the cyclic key stream, as in the original bcrypt
    const state = eksBlowfishSetup(cost, bcryptBase64Decode(saltB64, 16), Uint8Array.from(bytes));
    const cdata = CTEXT.slice();
    for (let round = 0; round < 64; round++) {
        for (let j = 0; j < cdata.length; j += 2) {
            encipher(state, cdata, j);
        }
    }
    const out = new Uint8Array(24);
    const view = new DataView(out.buffer);
    cdata.forEach((w, i) => view.setUint32(i * 4, w >>> 0, false));
    return bcryptBase64Encode(out.slice(0, 23));
};

/**
 * The full "$2a$cost$saltdigest" string, canonical (the salt is re-encoded from its 16 raw bytes).
 *
 * @param {string} password
 * @param {string} saltB64
 * @param {number} cost
 * @returns {string}
 */
export const bcryptHash = (password, saltB64, cost) => {
    const salt = bcryptBase64Encode(bcryptBase64Decode(saltB64, 16));
    return `$2a$${String(cost).padStart(2, '0')}$${salt}${bcryptDigest(password, saltB64, cost)}`;
};
