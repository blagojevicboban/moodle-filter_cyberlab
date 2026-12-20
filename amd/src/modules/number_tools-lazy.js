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
 * Tools for modular arithmetic and primes, the man in the middle of Diffie-Hellman and small elliptic curves.
 *
 * @module     filter_cyberlab/modules/number_tools-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {isPrime, rsaKey, rsaApply, dhPublic, dhShared, sha256Hex, MAX_TEACHING_PRIME} from '../lib/modern-lazy';
import {powSteps, extendedGcd, smallestDivisor, ulamSpiral, curve, ecdsaSign, ecdsaVerify} from '../lib/numbers-lazy';
import {textField, lineField, numberField, checkField, output, picture, failed, big} from './fields-lazy';

/** Largest number the primality test by trial division accepts. */
const MAX_TESTED = 10n ** 12n;

const modmathTool = (p) => ({
    fields: [numberField(p, 'a', 'label_base', 7), numberField(p, 'b', 'label_exponent', 13),
        numberField(p, 'n', 'label_modulus', 40)],
    outputs: [output('power', 'label_power'), output('euclid', 'label_euclid'), output('inverse', 'label_inverse'),
        output('prime', 'label_primality')],
    keys: ['err_numbers', 'pow_step', 'mod_no_inverse', 'mod_inverse', 'mod_prime', 'mod_composite'],
    compute: (v, t) => {
        const [a, b, n] = [big(v.a), big(v.b), big(v.n)];
        if (a === null || b === null || n === null || n < 2n) {
            return failed('err_numbers');
        }
        const power = powSteps(a, b, n);
        const euclid = extendedGcd(a, n);
        const divisor = smallestDivisor(n);
        const inverse = ((euclid.x % n) + n) % n;
        const rows = euclid.rows.map((r) => [r.q === null ? '-' : r.q, r.r, r.x, r.y].map((x) => String(x).padStart(8)).join(' '));
        return {outputs: {
            power: [...power.steps.map((s) => t('pow_step', {bit: s.bit, value: String(s.value)})),
                `${a}^${b} mod ${n} = ${power.result}`].join('\n'),
            euclid: ['       q        r        x        y', ...rows].join('\n'),
            inverse: euclid.gcd === 1n ? t('mod_inverse', {a: String(a), x: String(inverse), n: String(n)}) :
                t('mod_no_inverse', String(euclid.gcd)),
            prime: n <= MAX_TESTED && divisor === n ? t('mod_prime', String(n)) :
                t('mod_composite', {n: String(n), d: String(divisor), e: String(n / divisor)}),
        }};
    },
});

const ulamTool = (p) => ({
    fields: [numberField(p, 'size', 'label_side', 101), numberField(p, 'start', 'label_start', 1)],
    outputs: [picture('spiral', 'label_spiral')],
    keys: ['ulam_bad', 'ulam_count'],
    compute: (v) => {
        const [size, start] = [Number(v.size), Number(v.start)];
        if (!Number.isInteger(size) || size < 3 || size > 201 || size % 2 === 0 || !Number.isInteger(start) || start < 1 ||
                start > 100000) {
            return failed('ulam_bad');
        }
        const pixels = Uint8Array.from(ulamSpiral(size), (n) => (isPrime(BigInt(n + start - 1)) ? 20 : 240));
        const primes = pixels.filter((x) => x === 20).length;
        return {outputs: {spiral: {width: size, height: size, pixels}},
            status: {key: 'ulam_count', a: {primes, total: size * size}, ok: true}};
    },
});

// Fixed small signing keys of Alice and Bob in the signed variant: [p, q, e].
const SIGNERS = {alice: [61n, 53n, 17n], bob: [89n, 97n, 5n]};

const digestMod = async(text, n) => BigInt('0x' + (await sha256Hex(text)).slice(0, 8)) % n;

/**
 * Deliver one public value, possibly replaced on the way, and check the signature of the sender when there is one.
 *
 * @param {string} sender 'alice' or 'bob'
 * @param {bigint} sent public value of the sender
 * @param {bigint} received the value that arrives
 * @returns {Promise<{signature: bigint, valid: boolean}>}
 */
const checkSigned = async(sender, sent, received) => {
    const [p, q, e] = SIGNERS[sender];
    const key = rsaKey(p, q, e);
    const signature = rsaApply(await digestMod(`${sender}:${sent}`, key.n), key.d, key.n);
    return {signature, valid: rsaApply(signature, e, key.n) === await digestMod(`${sender}:${received}`, key.n)};
};

/**
 * The numbers of the exchange, or null when they are not usable.
 *
 * @param {Object} v field values
 * @returns {Object|null}
 */
const exchange = (v) => {
    const names = ['p', 'g', 'a', 'b', 'ma', 'mb'];
    const n = Object.fromEntries(names.map((name) => [name, big(v[name])]));
    if (names.some((name) => !n[name]) || n.g < 2n || n.g >= n.p) {
        return null;
    }
    return n;
};

const mitmTool = (p) => ({
    fields: [numberField(p, 'p', 'label_p', 467), numberField(p, 'g', 'label_g', 2), numberField(p, 'a', 'label_secret_a', 12),
        numberField(p, 'b', 'label_secret_b', 29), numberField(p, 'ma', 'label_mallory_a', 35),
        numberField(p, 'mb', 'label_mallory_b', 51), checkField(p, 'attack', 'label_attack', true),
        checkField(p, 'signed', 'label_signed')],
    outputs: [output('wire', 'label_wire'), output('secrets', 'label_secrets')],
    keys: ['err_numbers', 'err_not_prime', 'mitm_alice_sends', 'mitm_bob_sends', 'mitm_arrives', 'mitm_signature_ok',
        'mitm_signature_bad', 'mitm_alice', 'mitm_bob', 'mitm_mallory', 'mitm_honest', 'mitm_owned', 'mitm_stopped'],
    compute: async(v, t) => {
        const n = exchange(v);
        if (!n) {
            return failed('err_numbers');
        }
        if (!isPrime(n.p) || n.p > MAX_TEACHING_PRIME) {
            return failed('err_not_prime');
        }
        const A = dhPublic(n.g, n.a, n.p);
        const B = dhPublic(n.g, n.b, n.p);
        const toBob = v.attack ? dhPublic(n.g, n.ma, n.p) : A;
        const toAlice = v.attack ? dhPublic(n.g, n.mb, n.p) : B;
        const wire = [];
        let accepted = true;
        const legs = [['alice', A, toBob, 'mitm_alice_sends'], ['bob', B, toAlice, 'mitm_bob_sends']];
        for (const [sender, sent, arrived, key] of legs) {
            wire.push(t(key, String(sent)), t('mitm_arrives', String(arrived)));
            if (v.signed) {
                const check = await checkSigned(sender, sent, arrived);
                accepted = accepted && check.valid;
                wire.push(t(check.valid ? 'mitm_signature_ok' : 'mitm_signature_bad', String(check.signature)));
            }
        }
        const alice = String(dhShared(toAlice, n.a, n.p));
        const bob = String(dhShared(toBob, n.b, n.p));
        if (!accepted) {
            return {outputs: {wire: wire.join('\n')}, status: {key: 'mitm_stopped', ok: true}};
        }
        const secrets = [t('mitm_alice', alice), t('mitm_bob', bob)];
        if (v.attack) {
            secrets.push(t('mitm_mallory', {alice: String(dhShared(A, n.mb, n.p)), bob: String(dhShared(B, n.ma, n.p))}));
        }
        return {outputs: {wire: wire.join('\n'), secrets: secrets.join('\n')},
            status: {key: v.attack ? 'mitm_owned' : 'mitm_honest', ok: !v.attack}};
    },
});

/**
 * Parse "x, y".
 *
 * @param {string} text
 * @returns {number[]|null}
 */
export const parsePoint = (text) => {
    const m = /^\s*\(?\s*(\d{1,4})\s*[,; ]\s*(\d{1,4})\s*\)?\s*$/.exec(String(text));
    return m ? [Number(m[1]), Number(m[2])] : null;
};

const show = (point) => (point === null ? 'O' : `(${point[0]}, ${point[1]})`);

const curveFields = (p) => [numberField(p, 'p', 'label_p', 97), numberField(p, 'a', 'label_curve_a', 1),
    numberField(p, 'b', 'label_curve_b', 4), lineField(p, 'G', 'label_point_g', '0, 2')];

const CURVE_KEYS = ['ec_badcurve', 'ec_badpoint'];

/**
 * The curve and the base point of the fields, or the failed result.
 *
 * @param {Object} v field values
 * @returns {{c?: Object, G?: number[], error?: Object}}
 */
const curveFrom = (v) => {
    const c = curve(Number(v.p), Number(v.a), Number(v.b));
    if (!c) {
        return {error: failed('ec_badcurve')};
    }
    const G = parsePoint(v.G);
    return G && c.has(G) ? {c, G} : {error: failed('ec_badpoint')};
};

const secret = (value) => {
    const k = Number(value);
    return Number.isInteger(k) && k >= 1 && k <= 100000 ? k : null;
};

const PALETTE = [[255, 255, 255], [120, 120, 120], [214, 39, 40], [31, 119, 180], [44, 160, 44]];

/**
 * The points of a curve as a picture, with some of them marked.
 *
 * @param {Object} c
 * @param {Array} marked [point, palette index]
 * @returns {Object}
 */
const plot = (c, marked) => {
    const pixels = new Uint8Array(c.p * c.p);
    const set = (x, y, colour) => {
        if (x >= 0 && x < c.p && y >= 0 && y < c.p) {
            pixels[(c.p - 1 - y) * c.p + x] = colour;
        }
    };
    c.points().forEach(([x, y]) => set(x, y, 1));
    marked.filter(([point]) => point !== null).forEach(([[x, y], colour]) => {
        [[0, 0], [1, 0], [-1, 0], [0, 1], [0, -1]].forEach(([dx, dy]) => set(x + dx, y + dy, colour));
    });
    return {width: c.p, height: c.p, pixels, palette: PALETTE};
};

const pointsTool = (p) => ({
    fields: [...curveFields(p), lineField(p, 'Q', 'label_point_q'), numberField(p, 'k', 'label_scalar', 5)],
    outputs: [picture('plot', 'label_curve'), output('sum', 'label_sum'), output('multiples', 'label_multiples')],
    keys: [...CURVE_KEYS, 'err_numbers', 'ec_count'],
    compute: (v, t) => {
        const {c, G, error} = curveFrom(v);
        if (error) {
            return error;
        }
        const Q = parsePoint(v.Q);
        if (!Q || !c.has(Q)) {
            return failed('ec_badpoint');
        }
        const k = secret(v.k);
        if (k === null) {
            return failed('err_numbers');
        }
        const R = c.add(G, Q);
        const multiples = [];
        let M = null;
        for (let i = 1; i <= Math.min(k, 20); i++) {
            M = c.add(M, G);
            multiples.push(`${i}G = ${show(M)}`);
        }
        if (k > 20) {
            multiples.push(`${k}G = ${show(c.multiply(k, G))}`);
        }
        return {outputs: {plot: plot(c, [[G, 2], [Q, 3], [R, 4]]), sum: `G + Q = ${show(R)}\n2G = ${show(c.add(G, G))}`,
            multiples: multiples.join('\n')}, status: {key: 'ec_count', a: {points: c.points().length + 1, order: c.order(G)},
            ok: true}, text: t};
    },
});

const ecdhTool = (p) => ({
    fields: [...curveFields(p), numberField(p, 'da', 'label_secret_a', 17), numberField(p, 'db', 'label_secret_b', 31)],
    outputs: [output('pubA', 'label_public_a'), output('pubB', 'label_public_b'), output('sharedA', 'label_shared_a'),
        output('sharedB', 'label_shared_b')],
    keys: [...CURVE_KEYS, 'err_numbers', 'dh_same', 'dh_differ'],
    compute: (v) => {
        const {c, G, error} = curveFrom(v);
        if (error) {
            return error;
        }
        const [da, db] = [secret(v.da), secret(v.db)];
        if (da === null || db === null) {
            return failed('err_numbers');
        }
        const [A, B] = [c.multiply(da, G), c.multiply(db, G)];
        const [sa, sb] = [show(c.multiply(da, B)), show(c.multiply(db, A))];
        return {outputs: {pubA: show(A), pubB: show(B), sharedA: sa, sharedB: sb},
            status: {key: sa === sb ? 'dh_same' : 'dh_differ', ok: sa === sb}};
    },
});

const ecdsaTool = (p) => ({
    fields: [...curveFields(p), numberField(p, 'd', 'label_private', 17), numberField(p, 'k', 'label_nonce', 23),
        textField(p, 'message', 'label_message'), textField(p, 'received', 'label_received')],
    outputs: [output('order', 'label_order'), output('pub', 'label_public'), output('digest', 'label_digest'),
        output('signature', 'label_signature')],
    keys: [...CURVE_KEYS, 'ec_order_not_prime', 'ec_bad_secret', 'ec_retry', 'sig_valid', 'sig_invalid'],
    compute: async(v) => {
        const {c, G, error} = curveFrom(v);
        if (error) {
            return error;
        }
        const n = c.order(G);
        if (!isPrime(BigInt(n))) {
            return failed('ec_order_not_prime', n);
        }
        const [d, k] = [secret(v.d), secret(v.k)];
        if (d === null || k === null || d >= n || k >= n) {
            return failed('ec_bad_secret', n - 1);
        }
        const z = Number(await digestMod(v.message, BigInt(n)));
        const Q = c.multiply(d, G);
        const outputs = {order: String(n), pub: show(Q), digest: String(z)};
        const signature = ecdsaSign(c, G, n, d, k, z);
        if (!signature) {
            return {outputs, status: {key: 'ec_retry', ok: false}};
        }
        const valid = ecdsaVerify(c, G, n, Q, Number(await digestMod(v.received, BigInt(n))), signature);
        return {outputs: {...outputs, signature: `r = ${signature.r}, s = ${signature.s}`},
            status: {key: valid ? 'sig_valid' : 'sig_invalid', ok: valid}};
    },
});

/** The tools, by the tool name of the scenario. */
export const TOOLS = {
    'modmath': modmathTool, 'ulam': ulamTool, 'dh_mitm': mitmTool, 'ec_points': pointsTool, 'ecdh': ecdhTool, 'ecdsa': ecdsaTool,
};
