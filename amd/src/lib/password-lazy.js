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
 * Password strength, brute-force time, salting and rainbow table lookups (pure functions).
 *
 * @module     filter_cyberlab/lib/password-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {sha256Hex} from './modern-lazy';

/** Passwords that every attacker tries first (a tiny sample for the exercises). */
export const COMMON_PASSWORDS = [
    '123456', 'password', '12345678', 'qwerty', '123456789', '12345', '1234', '111111', '1234567', 'dragon',
    'letmein', 'monkey', 'abc123', 'iloveyou', 'admin', 'welcome', 'sunshine', 'princess', 'football', 'master',
];

/**
 * Size of the character pool a password draws from, judged by the kinds of characters it contains.
 *
 * @param {string} password
 * @returns {number}
 */
export const poolSize = (password) => {
    let pool = 0;
    if (/[a-z]/.test(password)) {
        pool += 26;
    }
    if (/[A-Z]/.test(password)) {
        pool += 26;
    }
    if (/[0-9]/.test(password)) {
        pool += 10;
    }
    if (/[^A-Za-z0-9]/.test(password)) {
        pool += 33;
    }
    return pool;
};

/**
 * Entropy in bits of a randomly chosen password with the same length and pool: length * log2(pool).
 *
 * @param {string} password
 * @returns {number}
 */
export const entropyBits = (password) => {
    const pool = poolSize(password);
    return pool === 0 ? 0 : Array.from(password).length * Math.log2(pool);
};

/**
 * Seconds needed to try half of all combinations at a given guess rate.
 *
 * @param {number} bits entropy
 * @param {number} guessesPerSecond
 * @returns {number}
 */
export const crackSeconds = (bits, guessesPerSecond) => (2 ** (bits - 1)) / guessesPerSecond;

/**
 * Express seconds in the largest sensible unit.
 *
 * @param {number} seconds
 * @returns {{value: number, unit: string}} unit is one of second, minute, hour, day, year, centuries
 */
export const humanDuration = (seconds) => {
    const units = [['second', 60], ['minute', 60], ['hour', 24], ['day', 365], ['year', 100]];
    let value = seconds;
    for (const [unit, size] of units) {
        if (value < size) {
            return {value: Math.max(value, 0), unit};
        }
        value /= size;
    }
    return {value, unit: 'centuries'};
};

/**
 * Hash of salt + password with SHA-256 (for teaching only; real systems use bcrypt, scrypt or Argon2).
 *
 * @param {string} password
 * @param {string} salt
 * @returns {Promise<string>}
 */
export const saltedHash = (password, salt = '') => sha256Hex(salt + password);

/**
 * Build a rainbow table: hash to password for a list of passwords.
 *
 * @param {string[]} passwords
 * @returns {Promise<Map<string, string>>}
 */
export const buildTable = async(passwords) => {
    const table = new Map();
    for (const pw of passwords) {
        table.set(await sha256Hex(pw), pw);
    }
    return table;
};
