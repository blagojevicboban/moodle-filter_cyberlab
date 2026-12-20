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
 * Modular arithmetic with its steps, primes, the Ulam spiral and elliptic curves over small prime fields.
 *
 * @module     filter_cyberlab/lib/numbers-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {isPrime} from './modern-lazy';

/**
 * Square and multiply, bit by bit from the left.
 *
 * @param {bigint} base
 * @param {bigint} exp
 * @param {bigint} mod at least 1
 * @returns {{result: bigint, steps: {bit: string, value: bigint}[]}}
 */
export const powSteps = (base, exp, mod) => {
    let value = 1n % mod;
    const steps = Array.from(exp.toString(2), (bit) => {
        value = (value * value) % mod;
        if (bit === '1') {
            value = (value * base) % mod;
        }
        return {bit, value};
    });
    return {result: value, steps};
};

/**
 * Extended Euclidean algorithm: a x + b y = gcd(a, b).
 *
 * @param {bigint} a not negative
 * @param {bigint} b not negative
 * @returns {{gcd: bigint, x: bigint, y: bigint, rows: {q: (bigint|null), r: bigint, x: bigint, y: bigint}[]}}
 */
export const extendedGcd = (a, b) => {
    let previous = {q: null, r: a, x: 1n, y: 0n};
    let current = {q: null, r: b, x: 0n, y: 1n};
    const rows = [previous, current];
    while (current.r) {
        const q = previous.r / current.r;
        const next = {q, r: previous.r - q * current.r, x: previous.x - q * current.x, y: previous.y - q * current.y};
        rows.push(next);
        [previous, current] = [current, next];
    }
    return {gcd: previous.r, x: previous.x, y: previous.y, rows};
};

/**
 * The smallest divisor of a number greater than 1.
 *
 * @param {bigint} n at least 2
 * @returns {bigint} n itself when n is prime
 */
export const smallestDivisor = (n) => {
    for (let d = 2n; d * d <= n; d++) {
        if (n % d === 0n) {
            return d;
        }
    }
    return n;
};

/**
 * The numbers of the Ulam spiral: 1 in the middle, then counterclockwise outwards.
 *
 * @param {number} size odd side length
 * @returns {number[]} the numbers row by row
 */
export const ulamSpiral = (size) => {
    const grid = new Array(size * size).fill(0);
    let x = (size - 1) / 2;
    let y = x;
    let [dx, dy] = [1, 0];
    let leg = 1;
    let done = 0;
    let turns = 0;
    for (let n = 1; n <= size * size; n++) {
        grid[y * size + x] = n;
        x += dx;
        y += dy;
        done++;
        if (done === leg) {
            done = 0;
            [dx, dy] = [dy, -dx];
            turns++;
            if (turns % 2 === 0) {
                leg++;
            }
        }
    }
    return grid;
};

/** Largest field of the curves: they are drawn and their points are counted one by one. */
export const MAX_CURVE_PRIME = 499;

const mod = (n, p) => ((n % p) + p) % p;

const inverse = (n, p) => {
    const r = extendedGcd(BigInt(mod(n, p)), BigInt(p));
    return mod(Number(r.x), p);
};

/**
 * A curve y^2 = x^3 + a x + b over the field of p elements. A point is [x, y]; null is the point at infinity.
 *
 * @param {number} p prime from 5 to MAX_CURVE_PRIME
 * @param {number} a
 * @param {number} b
 * @returns {Object|null} null when p is not such a prime or the curve is singular
 */
export const curve = (p, a, b) => {
    if (!Number.isInteger(p) || p < 5 || p > MAX_CURVE_PRIME || !isPrime(BigInt(p)) || !Number.isInteger(a) ||
            !Number.isInteger(b) || mod(4 * a * a * a + 27 * b * b, p) === 0) {
        return null;
    }
    const has = (point) => point === null || (point.every((v) => Number.isInteger(v) && v >= 0 && v < p) &&
        mod(point[1] * point[1] - (point[0] * point[0] * point[0] + a * point[0] + b), p) === 0);
    const add = (P, Q) => {
        if (P === null) {
            return Q;
        }
        if (Q === null) {
            return P;
        }
        if (P[0] === Q[0] && mod(P[1] + Q[1], p) === 0) {
            return null;
        }
        const slope = P[0] === Q[0] ?
            mod((3 * P[0] * P[0] + a) * inverse(2 * P[1], p), p) :
            mod((Q[1] - P[1]) * inverse(Q[0] - P[0], p), p);
        const x = mod(slope * slope - P[0] - Q[0], p);
        return [x, mod(slope * (P[0] - x) - P[1], p)];
    };
    const multiply = (k, P) => {
        let out = null;
        for (const bit of k.toString(2)) {
            out = add(out, out);
            if (bit === '1') {
                out = add(out, P);
            }
        }
        return out;
    };
    const order = (P) => {
        let n = 1;
        for (let Q = P; Q !== null; Q = add(Q, P)) {
            n++;
        }
        return n;
    };
    const points = () => {
        const out = [];
        for (let x = 0; x < p; x++) {
            for (let y = 0; y < p; y++) {
                if (has([x, y])) {
                    out.push([x, y]);
                }
            }
        }
        return out;
    };
    return {p, a, b, has, add, multiply, order, points};
};

/**
 * ECDSA with small numbers: sign a digest.
 *
 * @param {Object} c curve
 * @param {number[]} G base point of prime order n
 * @param {number} n
 * @param {number} d private key, 1 to n - 1
 * @param {number} k nonce, 1 to n - 1
 * @param {number} z digest modulo n
 * @returns {{r: number, s: number}|null} null when this nonce gives r or s equal to 0
 */
export const ecdsaSign = (c, G, n, d, k, z) => {
    const R = c.multiply(k, G);
    const r = R === null ? 0 : R[0] % n;
    const s = mod(inverse(k, n) * (z + r * d), n);
    return r && s ? {r, s} : null;
};

/**
 * ECDSA verification.
 *
 * @param {Object} c curve
 * @param {number[]} G
 * @param {number} n order of G
 * @param {number[]} Q public key
 * @param {number} z digest modulo n
 * @param {{r: number, s: number}} signature
 * @returns {boolean}
 */
export const ecdsaVerify = (c, G, n, Q, z, {r, s}) => {
    if (r < 1 || r >= n || s < 1 || s >= n) {
        return false;
    }
    const w = inverse(s, n);
    const X = c.add(c.multiply(mod(z * w, n), G), c.multiply(mod(r * w, n), Q));
    return X !== null && X[0] % n === r;
};
