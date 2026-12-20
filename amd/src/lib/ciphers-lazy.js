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
 * Playfair, Hill, transposition, one-time pad, Atbash and affine ciphers (pure functions).
 *
 * @module     filter_cyberlab/lib/ciphers-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

const A = 65;

/**
 * Remainder that is never negative.
 *
 * @param {number} n
 * @param {number} m
 * @returns {number}
 */
const mod = (n, m) => ((n % m) + m) % m;

const letter = (n) => String.fromCharCode(A + mod(n, 26));
const index = (ch) => ch.charCodeAt(0) - A;

/**
 * The letters of a text in upper case; everything else is dropped.
 *
 * @param {string} text
 * @returns {string}
 */
export const lettersOnly = (text) => String(text).toUpperCase().replace(/[^A-Z]/g, '');

/**
 * Multiplicative inverse modulo 26.
 *
 * @param {number} a
 * @returns {number|null} null when a shares a factor with 26
 */
export const inverse26 = (a) => {
    for (let x = 1; x < 26; x++) {
        if (mod(a * x, 26) === 1) {
            return x;
        }
    }
    return null;
};

/**
 * The 25 letters of the Playfair square, row by row. J is written as I.
 *
 * @param {string} key
 * @returns {string}
 */
export const playfairSquare = (key) => {
    const all = (lettersOnly(key) + 'ABCDEFGHIKLMNOPQRSTUVWXYZ').replace(/J/g, 'I');
    return Array.from(new Set(all)).join('');
};

/**
 * Split a plain text into Playfair pairs: a filler separates equal letters and completes an odd length.
 *
 * @param {string} text
 * @returns {string[]}
 */
export const playfairPairs = (text) => {
    const s = lettersOnly(text).replace(/J/g, 'I');
    const pairs = [];
    let i = 0;
    while (i < s.length) {
        const first = s[i];
        const filler = first === 'X' ? 'Q' : 'X';
        if (i + 1 >= s.length || s[i + 1] === first) {
            pairs.push(first + filler);
            i += 1;
        } else {
            pairs.push(first + s[i + 1]);
            i += 2;
        }
    }
    return pairs;
};

/**
 * Apply the Playfair rules to one pair.
 *
 * @param {string} square
 * @param {string} pair two letters of the square
 * @param {number} step 1 to encrypt, -1 to decrypt
 * @returns {{input: string, output: string, rule: string}} rule is row, column or rectangle
 */
const playfairStep = (square, pair, step) => {
    const [a, b] = Array.from(pair, (ch) => square.indexOf(ch));
    const [ra, ca] = [Math.floor(a / 5), a % 5];
    const [rb, cb] = [Math.floor(b / 5), b % 5];
    const at = (r, c) => square[mod(r, 5) * 5 + mod(c, 5)];
    if (ra === rb) {
        return {input: pair, output: at(ra, ca + step) + at(rb, cb + step), rule: 'row'};
    }
    if (ca === cb) {
        return {input: pair, output: at(ra + step, ca) + at(rb + step, cb), rule: 'column'};
    }
    return {input: pair, output: at(ra, cb) + at(rb, ca), rule: 'rectangle'};
};

/**
 * Playfair cipher.
 *
 * @param {string} text
 * @param {string} key
 * @param {boolean} decrypt
 * @returns {{square: string, steps: Object[], text: string, invalid: boolean}} invalid when a ciphertext
 *   cannot come from Playfair (odd length or a pair of equal letters)
 */
export const playfair = (text, key, decrypt = false) => {
    const square = playfairSquare(key);
    let pairs;
    if (decrypt) {
        pairs = lettersOnly(text).replace(/J/g, 'I').match(/.{1,2}/g) || [];
        if (pairs.some((p) => p.length !== 2 || p[0] === p[1])) {
            return {square, steps: [], text: '', invalid: true};
        }
    } else {
        pairs = playfairPairs(text);
    }
    const steps = pairs.map((p) => playfairStep(square, p, decrypt ? -1 : 1));
    return {square, steps, text: steps.map((s) => s.output).join(''), invalid: false};
};

/**
 * Parse a 2x2 Hill key: four letters or four numbers, row by row.
 *
 * @param {string} key
 * @returns {number[]|null}
 */
export const hillKey = (key) => {
    const numbers = String(key).match(/\d+/g);
    if (numbers) {
        return numbers.length === 4 && !/[A-Za-z]/.test(key) ? numbers.map((n) => mod(Number(n), 26)) : null;
    }
    const letters = lettersOnly(key);
    return letters.length === 4 ? Array.from(letters, index) : null;
};

/**
 * Hill cipher with a 2x2 matrix.
 *
 * @param {string} text
 * @param {number[]} k matrix [a, b, c, d]
 * @param {boolean} decrypt
 * @returns {{det: number, matrix: (number[]|null), text: string}} matrix is the one applied; null when the key
 *   has no inverse modulo 26
 */
export const hill = (text, k, decrypt = false) => {
    const det = mod(k[0] * k[3] - k[1] * k[2], 26);
    const inv = inverse26(det);
    if (inv === null) {
        return {det, matrix: null, text: ''};
    }
    const m = decrypt ? [k[3], -k[1], -k[2], k[0]].map((v) => mod(v * inv, 26)) : k;
    let s = lettersOnly(text);
    if (s.length % 2) {
        s += 'X';
    }
    let out = '';
    for (let i = 0; i < s.length; i += 2) {
        const x = index(s[i]);
        const y = index(s[i + 1]);
        out += letter(m[0] * x + m[1] * y) + letter(m[2] * x + m[3] * y);
    }
    return {det, matrix: m, text: out};
};

/**
 * The order in which the columns of a keyword are read: alphabetically, equal letters from left to right.
 *
 * @param {string} key
 * @returns {number[]} column numbers, first read first
 */
export const columnOrder = (key) => Array.from(lettersOnly(key), (ch, i) => [ch, i])
    .sort((a, b) => a[0].localeCompare(b[0]) || a[1] - b[1])
    .map((pair) => pair[1]);

/**
 * Columnar transposition without padding.
 *
 * @param {string} text
 * @param {string} key keyword of at least two letters
 * @param {boolean} decrypt
 * @returns {string}
 */
export const columnar = (text, key, decrypt = false) => {
    const s = lettersOnly(text);
    const order = columnOrder(key);
    const width = order.length;
    if (width < 2) {
        return s;
    }
    const positions = [];
    order.forEach((column) => {
        for (let i = column; i < s.length; i += width) {
            positions.push(i);
        }
    });
    if (!decrypt) {
        return positions.map((p) => s[p]).join('');
    }
    const out = new Array(s.length);
    positions.forEach((p, i) => {
        out[p] = s[i];
    });
    return out.join('');
};

/**
 * The grid of a columnar transposition: the key, the reading order and the rows.
 *
 * @param {string} plain
 * @param {string} key
 * @returns {string}
 */
export const columnarGrid = (plain, key) => {
    const k = lettersOnly(key);
    if (k.length < 2) {
        return '';
    }
    const rank = new Array(k.length);
    columnOrder(k).forEach((column, i) => {
        rank[column] = i + 1;
    });
    const line = (cells) => cells.map((c) => String(c).padStart(3)).join('');
    const rows = lettersOnly(plain).match(new RegExp(`.{1,${k.length}}`, 'g')) || [];
    return [line(Array.from(k)), line(rank), ...rows.map((r) => line(Array.from(r)))].join('\n');
};

/**
 * Two columnar transpositions in a row.
 *
 * @param {string} text
 * @param {string} first
 * @param {string} second
 * @param {boolean} decrypt
 * @returns {{middle: string, text: string}} middle is the text between the two steps
 */
export const doubleColumnar = (text, first, second, decrypt = false) => {
    const middle = columnar(text, decrypt ? second : first, decrypt);
    return {middle, text: columnar(middle, decrypt ? first : second, decrypt)};
};

/**
 * One-time pad over the letters A to Z (addition modulo 26). A key that is too short is repeated.
 *
 * @param {string} text
 * @param {string} key
 * @param {boolean} decrypt
 * @returns {{text: string, repeated: boolean}}
 */
export const otpLetters = (text, key, decrypt = false) => {
    const s = lettersOnly(text);
    const k = lettersOnly(key);
    if (!k) {
        return {text: '', repeated: true};
    }
    const out = Array.from(s, (ch, i) => letter(index(ch) + (decrypt ? -1 : 1) * index(k[i % k.length])));
    return {text: out.join(''), repeated: k.length < s.length};
};

/**
 * XOR of two equally encoded byte arrays; the second is repeated when it is shorter.
 *
 * @param {number[]|Uint8Array} bytes
 * @param {number[]|Uint8Array} key not empty
 * @returns {number[]}
 */
// eslint-disable-next-line no-bitwise
const xorBytes = (bytes, key) => Array.from(bytes, (b, i) => b ^ key[i % key.length]);

const toHex = (bytes) => bytes.map((b) => b.toString(16).padStart(2, '0')).join(' ');

/**
 * One-time pad over bytes (XOR). The cipher text is written in hexadecimal.
 *
 * @param {string} text plain text, or hexadecimal cipher text when decrypting
 * @param {string} key
 * @param {boolean} decrypt
 * @returns {{text: string, repeated: boolean}|null} null for invalid hexadecimal input
 */
export const otpXor = (text, key, decrypt = false) => {
    const encoder = new TextEncoder();
    const k = encoder.encode(String(key));
    if (!k.length) {
        return {text: '', repeated: true};
    }
    if (!decrypt) {
        const bytes = encoder.encode(String(text));
        return {text: toHex(xorBytes(bytes, k)), repeated: k.length < bytes.length};
    }
    const hex = String(text).replace(/\s/g, '');
    if (hex.length % 2 || /[^0-9a-fA-F]/.test(hex)) {
        return null;
    }
    const bytes = (hex.match(/../g) || []).map((h) => parseInt(h, 16));
    return {text: new TextDecoder().decode(new Uint8Array(xorBytes(bytes, k))), repeated: k.length < bytes.length};
};

/**
 * Crib dragging against two letter cipher texts made with the same pad: if the guessed word stands at a position
 * of one message, this is what the other message has there. The key cancels out: p2 = c2 - c1 + p1.
 *
 * @param {string} c1
 * @param {string} c2
 * @param {string} crib guessed word of the first message
 * @returns {{position: number, fragment: string}[]} positions counted from 1
 */
export const cribDrag = (c1, c2, crib) => {
    const a = lettersOnly(c1);
    const b = lettersOnly(c2);
    const word = lettersOnly(crib);
    const out = [];
    if (!word) {
        return out;
    }
    for (let start = 0; start + word.length <= Math.min(a.length, b.length); start++) {
        const fragment = Array.from(word, (ch, i) => letter(index(b[start + i]) - index(a[start + i]) + index(ch)));
        out.push({position: start + 1, fragment: fragment.join('')});
    }
    return out;
};

/**
 * Apply a function to every letter, keeping case and other characters.
 *
 * @param {string} text
 * @param {function(number): number} map letter number to letter number
 * @returns {string}
 */
const mapLetters = (text, map) => String(text).replace(/[A-Za-z]/g, (ch) => {
    const base = ch >= 'a' ? 97 : A;
    return String.fromCharCode(base + mod(map(ch.charCodeAt(0) - base), 26));
});

/**
 * Atbash: the alphabet reversed. It is its own inverse.
 *
 * @param {string} text
 * @returns {string}
 */
export const atbash = (text) => mapLetters(text, (x) => 25 - x);

/**
 * Affine cipher E(x) = a x + b mod 26.
 *
 * @param {string} text
 * @param {number} a
 * @param {number} b
 * @param {boolean} decrypt
 * @returns {string|null} null when a has no inverse modulo 26
 */
export const affine = (text, a, b, decrypt = false) => {
    const inv = inverse26(mod(a, 26));
    if (inv === null) {
        return null;
    }
    return mapLetters(text, decrypt ? (y) => inv * (y - b) : (x) => a * x + b);
};
