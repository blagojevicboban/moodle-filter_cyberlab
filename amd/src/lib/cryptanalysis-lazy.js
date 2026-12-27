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
 * Breaking classic ciphers: Kasiski examination, index of coincidence and frequency scores (pure functions).
 *
 * @module     filter_cyberlab/lib/cryptanalysis-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {ENGLISH_FREQ, letterFrequencies} from './classic-lazy';
import {affine, lettersOnly} from './ciphers-lazy';

/**
 * Relative frequency of the letters of Serbian text in Latin script without diacritics, in percent (A to Z);
 * đ is written dj. Measured on the sr_lt language strings of the lab plugins.
 */
export const SERBIAN_FREQ = [
    12.00, 1.35, 2.82, 3.68, 9.87, 0.50, 1.34, 0.41, 8.82, 4.32, 3.59, 3.21, 2.82,
    6.62, 8.38, 3.79, 0.01, 6.22, 5.33, 4.93, 3.87, 3.44, 0.01, 0.01, 0.01, 2.69,
];

export const FREQUENCIES = {en: ENGLISH_FREQ, sr: SERBIAN_FREQ};

/**
 * Chi-squared distance of a text from a frequency table (smaller is closer).
 *
 * @param {string} text
 * @param {number[]} table percentages for A to Z
 * @returns {number}
 */
export const chiSquared = (text, table) => {
    const {counts, total} = letterFrequencies(text);
    if (total === 0) {
        return Infinity;
    }
    return counts.reduce((sum, c, i) => {
        const expected = (table[i] * total) / 100;
        return sum + ((c - expected) ** 2) / expected;
    }, 0);
};

/**
 * Index of coincidence: the chance that two letters of the text are equal.
 *
 * @param {string} text
 * @returns {number} about 0.066 for English, 0.038 for random letters
 */
export const indexOfCoincidence = (text) => {
    const {counts, total} = letterFrequencies(text);
    if (total < 2) {
        return 0;
    }
    return counts.reduce((sum, c) => sum + c * (c - 1), 0) / (total * (total - 1));
};

/**
 * Split the letters into the columns that share a key letter.
 *
 * @param {string} cipher
 * @param {number} length key length
 * @returns {string[]}
 */
export const columns = (cipher, length) => {
    const out = new Array(length).fill('');
    Array.from(lettersOnly(cipher)).forEach((ch, i) => {
        out[i % length] += ch;
    });
    return out;
};

/**
 * Average index of coincidence of the columns for every key length.
 *
 * @param {string} cipher
 * @param {number} max longest key length
 * @returns {{length: number, ic: number}[]}
 */
export const icByLength = (cipher, max = 12) => {
    const out = [];
    for (let length = 1; length <= max; length++) {
        const parts = columns(cipher, length);
        out.push({length, ic: parts.reduce((sum, p) => sum + indexOfCoincidence(p), 0) / length});
    }
    return out;
};

/**
 * Kasiski examination: repeated groups of letters, the distances between them and how many distances each
 * possible key length divides.
 *
 * @param {string} cipher
 * @param {number} size length of the groups
 * @param {number} max longest key length
 * @returns {{repeats: {group: string, distances: number[]}[], factors: {length: number, count: number}[]}}
 */
export const kasiski = (cipher, size = 3, max = 12) => {
    const s = lettersOnly(cipher);
    const seen = new Map();
    for (let i = 0; i + size <= s.length; i++) {
        const group = s.slice(i, i + size);
        if (!seen.has(group)) {
            seen.set(group, []);
        }
        seen.get(group).push(i);
    }
    const repeats = [];
    for (const [group, at] of seen) {
        if (at.length > 1) {
            repeats.push({group, distances: at.slice(1).map((p, i) => p - at[i])});
        }
    }
    repeats.sort((a, b) => b.distances.length - a.distances.length || a.group.localeCompare(b.group));
    const distances = repeats.flatMap((r) => r.distances);
    const factors = [];
    for (let length = 2; length <= max; length++) {
        const count = distances.filter((d) => d % length === 0).length;
        if (count) {
            factors.push({length, count});
        }
    }
    factors.sort((a, b) => b.count - a.count || a.length - b.length);
    return {repeats, factors};
};

/**
 * The most likely key letters of one column.
 *
 * @param {string} column letters encrypted with the same key letter
 * @param {number[]} table frequencies of the language
 * @param {number} count how many candidates
 * @returns {{letter: string, score: number}[]} best first
 */
export const keyLetters = (column, table, count = 3) => {
    const s = lettersOnly(column);
    return Array.from({length: 26}, (v, shift) => {
        const plain = Array.from(s, (ch) => String.fromCharCode(65 + ((ch.charCodeAt(0) - 65 - shift + 26) % 26))).join('');
        return {letter: String.fromCharCode(65 + shift), score: chiSquared(plain, table)};
    }).sort((a, b) => a.score - b.score).slice(0, count);
};

/**
 * Try all 312 affine keys and rank the decryptions by the frequencies of the language.
 *
 * @param {string} cipher
 * @param {number[]} table
 * @param {number} count how many candidates
 * @returns {{a: number, b: number, text: string, score: number}[]} best first
 */
export const affineBruteForce = (cipher, table, count = 5) => {
    const out = [];
    for (let a = 1; a < 26; a += 2) {
        for (let b = 0; b < 26; b++) {
            const text = affine(cipher, a, b, true);
            if (text !== null) {
                out.push({a, b, text, score: chiSquared(text, table)});
            }
        }
    }
    return out.sort((x, y) => x.score - y.score).slice(0, count);
};
