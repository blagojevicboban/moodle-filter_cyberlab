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
 * Hashes, HMAC and the small-number RSA and Diffie-Hellman of the teaching examples (pure functions).
 *
 * @module     filter_cyberlab/lib/modern-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

const encoder = new TextEncoder();

/**
 * Hexadecimal text of bytes.
 *
 * @param {ArrayBuffer} buffer
 * @returns {string}
 */
const toHex = (buffer) => Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, '0')).join('');

/**
 * SHA-256 of a text, as 64 hexadecimal digits.
 *
 * @param {string} text
 * @returns {Promise<string>}
 */
export const sha256Hex = async(text) => toHex(await crypto.subtle.digest('SHA-256', encoder.encode(String(text))));

/**
 * HMAC-SHA-256 of a message, as 64 hexadecimal digits.
 *
 * @param {string} key
 * @param {string} message
 * @returns {Promise<string>}
 */
export const hmacSha256Hex = async(key, message) => {
    const k = await crypto.subtle.importKey('raw', encoder.encode(String(key)), {name: 'HMAC', hash: 'SHA-256'}, false, ['sign']);
    return toHex(await crypto.subtle.sign('HMAC', k, encoder.encode(String(message))));
};

/**
 * Number of different bits between two hexadecimal strings of the same length.
 *
 * @param {string} a
 * @param {string} b
 * @returns {number}
 */
export const differingBits = (a, b) => {
    let bits = 0;
    for (let i = 0; i < Math.min(a.length, b.length); i++) {
        const [x, y] = [parseInt(a[i], 16), parseInt(b[i], 16)];
        for (let k = 0; k < 4; k++) {
            if (Math.floor(x / 2 ** k) % 2 !== Math.floor(y / 2 ** k) % 2) {
                bits++;
            }
        }
    }
    return bits;
};

/**
 * Greatest common divisor.
 *
 * @param {bigint} a
 * @param {bigint} b
 * @returns {bigint}
 */
export const gcd = (a, b) => {
    while (b) {
        [a, b] = [b, a % b];
    }
    return a < 0n ? -a : a;
};

/**
 * Modular exponentiation by squaring.
 *
 * @param {bigint} base
 * @param {bigint} exp
 * @param {bigint} mod
 * @returns {bigint}
 */
export const modPow = (base, exp, mod) => {
    let result = 1n;
    base %= mod;
    while (exp > 0n) {
        if (exp % 2n === 1n) {
            result = (result * base) % mod;
        }
        base = (base * base) % mod;
        exp /= 2n;
    }
    return result;
};

/**
 * Modular inverse by the extended Euclidean algorithm.
 *
 * @param {bigint} a
 * @param {bigint} m
 * @returns {bigint|null} null when a and m are not coprime
 */
export const modInverse = (a, m) => {
    let [oldR, r] = [((a % m) + m) % m, m];
    let [oldS, s] = [1n, 0n];
    while (r) {
        const q = oldR / r;
        [oldR, r] = [r, oldR - q * r];
        [oldS, s] = [s, oldS - q * s];
    }
    return oldR === 1n ? ((oldS % m) + m) % m : null;
};

/**
 * Trial division primality test, enough for the small numbers of the examples.
 *
 * @param {bigint} n
 * @returns {boolean}
 */
export const isPrime = (n) => {
    if (n < 2n) {
        return false;
    }
    for (let d = 2n; d * d <= n; d++) {
        if (n % d === 0n) {
            return false;
        }
    }
    return true;
};

/** Largest prime accepted in the RSA and Diffie-Hellman examples (they must stay instant and are not secure). */
export const MAX_TEACHING_PRIME = 1000000n;

/**
 * Educational RSA key from two small primes and a public exponent.
 *
 * @param {bigint} p
 * @param {bigint} q
 * @param {bigint} e
 * @returns {{ok: boolean, error?: string, n?: bigint, phi?: bigint, d?: bigint}}
 */
export const rsaKey = (p, q, e) => {
    if (p === q) {
        return {ok: false, error: 'same_primes'};
    }
    if (!isPrime(p) || !isPrime(q) || p > MAX_TEACHING_PRIME || q > MAX_TEACHING_PRIME) {
        return {ok: false, error: 'not_prime'};
    }
    const n = p * q;
    const phi = (p - 1n) * (q - 1n);
    if (e <= 1n || e >= phi || gcd(e, phi) !== 1n) {
        return {ok: false, error: 'bad_exponent'};
    }
    return {ok: true, n, phi, d: modInverse(e, phi)};
};

/**
 * Educational RSA on one number m with 0 <= m < n.
 *
 * @param {bigint} m
 * @param {bigint} exponent e to encrypt, d to decrypt
 * @param {bigint} n
 * @returns {bigint}
 */
export const rsaApply = (m, exponent, n) => modPow(m, exponent, n);

/**
 * Diffie-Hellman public value g^a mod p.
 *
 * @param {bigint} g
 * @param {bigint} a private value
 * @param {bigint} p
 * @returns {bigint}
 */
export const dhPublic = (g, a, p) => modPow(g, a, p);

/**
 * Diffie-Hellman shared secret B^a mod p.
 *
 * @param {bigint} other public value of the other side
 * @param {bigint} a own private value
 * @param {bigint} p
 * @returns {bigint}
 */
export const dhShared = (other, a, p) => modPow(other, a, p);
