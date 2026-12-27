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
 * Classic ciphers and frequency analysis (pure functions).
 *
 * @module     filter_cyberlab/lib/classic-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

/** Relative frequency of the letters of English text, in percent (A to Z). */
export const ENGLISH_FREQ = [
    8.17, 1.49, 2.78, 4.25, 12.70, 2.23, 2.02, 6.09, 6.97, 0.15, 0.77, 4.03, 2.41,
    6.75, 7.51, 1.93, 0.10, 5.99, 6.33, 9.06, 2.76, 0.98, 2.36, 0.15, 1.97, 0.07,
];

/**
 * Shift one letter, keeping case. Other characters are returned unchanged.
 *
 * @param {string} ch single character
 * @param {number} shift
 * @returns {string}
 */
const shiftChar = (ch, shift) => {
    const code = ch.charCodeAt(0);
    let base = 0;
    if (code >= 65 && code <= 90) {
        base = 65;
    } else if (code >= 97 && code <= 122) {
        base = 97;
    } else {
        return ch;
    }
    return String.fromCharCode(base + ((((code - base + shift) % 26) + 26) % 26));
};

/**
 * Caesar cipher: shift every letter by the same amount.
 *
 * @param {string} text
 * @param {number} shift positive to the right, negative to the left
 * @returns {string}
 */
export const caesar = (text, shift) => Array.from(String(text), (ch) => shiftChar(ch, shift)).join('');

/**
 * All 25 possible decryptions of a Caesar ciphertext.
 *
 * @param {string} cipher
 * @returns {{shift: number, text: string}[]}
 */
export const caesarBruteForce = (cipher) => {
    const out = [];
    for (let shift = 1; shift <= 25; shift++) {
        out.push({shift, text: caesar(cipher, -shift)});
    }
    return out;
};

/**
 * Vigenere cipher. Only letters are shifted and only they advance the key.
 *
 * @param {string} text
 * @param {string} key letters only; other characters of the key are ignored
 * @param {boolean} decrypt
 * @returns {string}
 */
export const vigenere = (text, key, decrypt = false) => {
    const shifts = Array.from(String(key).toUpperCase()).filter((c) => c >= 'A' && c <= 'Z').map((c) => c.charCodeAt(0) - 65);
    if (shifts.length === 0) {
        return String(text);
    }
    let i = 0;
    return Array.from(String(text), (ch) => {
        if (!/[A-Za-z]/.test(ch)) {
            return ch;
        }
        const s = shifts[i++ % shifts.length];
        return shiftChar(ch, decrypt ? -s : s);
    }).join('');
};

/**
 * Count the letters A to Z, ignoring case.
 *
 * @param {string} text
 * @returns {{counts: number[], total: number, percent: number[]}}
 */
export const letterFrequencies = (text) => {
    const counts = new Array(26).fill(0);
    let total = 0;
    for (const ch of String(text).toUpperCase()) {
        if (ch >= 'A' && ch <= 'Z') {
            counts[ch.charCodeAt(0) - 65]++;
            total++;
        }
    }
    return {counts, total, percent: counts.map((c) => (total ? (c * 100) / total : 0))};
};

/**
 * Chi-squared distance of a text from English letter frequencies (smaller is more English).
 *
 * @param {string} text
 * @returns {number}
 */
export const chiSquaredEnglish = (text) => {
    const {counts, total} = letterFrequencies(text);
    if (total === 0) {
        return Infinity;
    }
    return counts.reduce((sum, c, i) => {
        const expected = (ENGLISH_FREQ[i] * total) / 100;
        return sum + ((c - expected) ** 2) / expected;
    }, 0);
};

/**
 * Guess the Caesar shift with frequency analysis.
 *
 * @param {string} cipher
 * @returns {number} shift 0 to 25 that makes the text look most like English
 */
export const guessCaesarShift = (cipher) => {
    let best = 0;
    let bestScore = Infinity;
    for (let shift = 0; shift < 26; shift++) {
        const score = chiSquaredEnglish(caesar(cipher, -shift));
        if (score < bestScore) {
            bestScore = score;
            best = shift;
        }
    }
    return best;
};
