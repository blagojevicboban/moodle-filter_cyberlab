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
 * Modern cryptography: hash avalanche, HMAC, Diffie-Hellman, small-number RSA and signatures; AES, stream ciphers,
 * hashes, modular arithmetic and elliptic curves are in aes_tools, stream_tools and number_tools.
 *
 * @module     filter_cyberlab/modules/crypto_modern-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {
    sha256Hex, hmacSha256Hex, differingBits, rsaKey, rsaApply, dhPublic, dhShared, isPrime, MAX_TEACHING_PRIME,
} from '../lib/modern-lazy';
import {TOOLS as AES_TOOLS} from './aes_tools-lazy';
import {TOOLS as STREAM_TOOLS} from './stream_tools-lazy';
import {TOOLS as NUMBER_TOOLS} from './number_tools-lazy';
import {TOOLS as PKI_TOOLS} from './pki_tools-lazy';
import {TOOLS as NETCRYPTO_TOOLS} from './netcrypto_tools-lazy';

/**
 * Parse a non-negative whole number.
 *
 * @param {string} value
 * @returns {bigint|null}
 */
const big = (value) => (/^\s*\d{1,12}\s*$/.test(String(value)) ? BigInt(String(value).trim()) : null);

const num = (name, label, value) => ({name, label, type: 'number', value});
const txt = (name, label, value) => ({name, label, type: 'text', value});

const avalanche = (p) => ({
    fields: [txt('a', 'label_message_a', p.a || ''), txt('b', 'label_message_b', p.b || '')],
    outputs: [{name: 'hashA', label: 'label_hash_a'}, {name: 'hashB', label: 'label_hash_b'}],
    keys: ['avalanche_result'],
    compute: async(v) => {
        const [ha, hb] = [await sha256Hex(v.a), await sha256Hex(v.b)];
        const bits = differingBits(ha, hb);
        return {outputs: {hashA: ha, hashB: hb},
            status: {key: 'avalanche_result', a: {bits, percent: ((bits * 100) / 256).toFixed(1)}, ok: true}};
    },
});

const hmac = (p) => ({
    fields: [txt('key', 'label_key', p.key || ''), txt('message', 'label_message', p.message || ''),
        txt('received', 'label_received', p.received || p.message || '')],
    outputs: [{name: 'tag', label: 'label_tag'}, {name: 'receivedTag', label: 'label_received_tag'}],
    keys: ['hmac_ok', 'hmac_bad'],
    compute: async(v) => {
        const [tag, receivedTag] = [await hmacSha256Hex(v.key, v.message), await hmacSha256Hex(v.key, v.received)];
        return {outputs: {tag, receivedTag}, status: {key: tag === receivedTag ? 'hmac_ok' : 'hmac_bad', ok: tag === receivedTag}};
    },
});

const dh = (p) => ({
    fields: [num('p', 'label_p', p.p), num('g', 'label_g', p.g), num('a', 'label_secret_a', p.a), num('b', 'label_secret_b', p.b)],
    outputs: [{name: 'pubA', label: 'label_public_a'}, {name: 'pubB', label: 'label_public_b'},
        {name: 'sharedA', label: 'label_shared_a'}, {name: 'sharedB', label: 'label_shared_b'}],
    keys: ['err_numbers', 'dh_same', 'dh_differ', 'err_not_prime', 'teaching_warning'],
    compute: (v) => {
        const [P, g, a, b] = [big(v.p), big(v.g), big(v.a), big(v.b)];
        if (!P || !g || !a || !b || g < 2n || g >= P || a < 1n || b < 1n) {
            return {outputs: {}, status: {key: 'err_numbers', ok: false}};
        }
        if (!isPrime(P) || P > MAX_TEACHING_PRIME) {
            return {outputs: {}, status: {key: 'err_not_prime', ok: false}};
        }
        const [A, B] = [dhPublic(g, a, P), dhPublic(g, b, P)];
        const [sa, sb] = [dhShared(B, a, P), dhShared(A, b, P)];
        return {outputs: {pubA: String(A), pubB: String(B), sharedA: String(sa), sharedB: String(sb)},
            status: {key: sa === sb ? 'dh_same' : 'dh_differ', ok: sa === sb}};
    },
});

/**
 * Compute the RSA key of the fields, or an error status.
 *
 * @param {Object} v field values
 * @returns {{key?: Object, status?: Object}}
 */
const rsaFromFields = (v) => {
    const [p, q, e] = [big(v.p), big(v.q), big(v.e)];
    if (!p || !q || !e) {
        return {status: {key: 'err_numbers', ok: false}};
    }
    const key = rsaKey(p, q, e);
    return key.ok ? {key, e} : {status: {key: 'rsa_err_' + key.error, ok: false}};
};

const rsa = (p) => ({
    fields: [num('p', 'label_p', p.p), num('q', 'label_q', p.q), num('e', 'label_e', p.e), num('m', 'label_m', p.m)],
    outputs: [{name: 'n', label: 'label_n'}, {name: 'phi', label: 'label_phi'}, {name: 'd', label: 'label_d'},
        {name: 'c', label: 'label_c'}, {name: 'dec', label: 'label_dec'}],
    keys: ['err_numbers', 'rsa_err_same_primes', 'rsa_err_not_prime', 'rsa_err_bad_exponent', 'rsa_err_m_range',
        'teaching_warning'],
    compute: (v) => {
        const r = rsaFromFields(v);
        if (!r.key) {
            return {outputs: {}, status: r.status};
        }
        const {n, phi, d} = r.key;
        const out = {n: String(n), phi: String(phi), d: String(d)};
        const m = big(v.m);
        if (m === null || m >= n) {
            return {outputs: out, status: {key: 'rsa_err_m_range', ok: false}};
        }
        const c = rsaApply(m, r.e, n);
        out.c = String(c);
        out.dec = String(rsaApply(c, d, n));
        return {outputs: out, status: {key: 'teaching_warning', ok: true}};
    },
});

/**
 * The message digest of the signature example: the first 32 bits of SHA-256 reduced modulo n.
 *
 * @param {string} message
 * @param {bigint} n
 * @returns {Promise<bigint>}
 */
const digestMod = async(message, n) => BigInt('0x' + (await sha256Hex(message)).slice(0, 8)) % n;

const signature = (p) => ({
    fields: [num('p', 'label_p', p.p), num('q', 'label_q', p.q), num('e', 'label_e', p.e),
        txt('message', 'label_message', p.message || ''), txt('received', 'label_received', p.received || p.message || '')],
    outputs: [{name: 'digest', label: 'label_digest'}, {name: 'signature', label: 'label_signature'},
        {name: 'check', label: 'label_check'}],
    keys: ['err_numbers', 'rsa_err_same_primes', 'rsa_err_not_prime', 'rsa_err_bad_exponent', 'sig_valid', 'sig_invalid'],
    compute: async(v) => {
        const r = rsaFromFields(v);
        if (!r.key) {
            return {outputs: {}, status: r.status};
        }
        const {n, d} = r.key;
        const sig = rsaApply(await digestMod(v.message, n), d, n);
        const check = rsaApply(sig, r.e, n);
        const valid = check === await digestMod(v.received, n);
        return {outputs: {digest: String(await digestMod(v.message, n)), signature: String(sig), check: String(check)},
            status: {key: valid ? 'sig_valid' : 'sig_invalid', ok: valid}};
    },
});

const TOOLS = {avalanche, hmac, dh, rsa, signature, ...AES_TOOLS, ...STREAM_TOOLS, ...NUMBER_TOOLS, ...PKI_TOOLS,
    ...NETCRYPTO_TOOLS};

/**
 * Descriptor of the tool.
 *
 * @param {Object} p scenario params
 * @returns {Object}
 */
export const describe = (p) => (TOOLS[p.tool] || avalanche)(p);
