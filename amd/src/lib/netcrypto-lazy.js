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
 * Network cryptography analysis: WEP repeated-IV attack, WPA2 4-way handshake dictionary attack, and TLS 1.3 handshake.
 *
 * Pure functions over simulated frames; no real network traffic.
 *
 * @module     filter_cyberlab/lib/netcrypto-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

/* eslint-disable no-bitwise */

import {utf8, hex, fromHex, rc4} from './bytes-lazy';
import {sha256} from './hashes-lazy';
import {WORDLIST} from './attacks-lazy';
import {SAMPLE_CERTS, SAMPLE_CRL, pemToDer, parseX509, verifyX509} from './pki-lazy';

/**
 * Encrypt two WEP frames with the same 24-bit IV and key, then compute C1 XOR C2.
 *
 * @param {string} key WEP secret key
 * @param {string} ivHex 6 hex digits (24-bit IV)
 * @param {string} frame1
 * @param {string} frame2
 * @returns {{c1: Uint8Array, c2: Uint8Array, xor: Uint8Array}|null} null when the IV is not 24 bits
 */
export const wepReuse = (key, ivHex, frame1, frame2) => {
    const iv = fromHex(ivHex);
    if (!iv || iv.length !== 3) {
        return null;
    }
    const seed = Uint8Array.from([...iv, ...utf8(key)]);
    const p1 = utf8(frame1);
    const p2 = utf8(frame2);
    const len = Math.max(p1.length, p2.length);
    const stream = rc4(seed, new Uint8Array(len)).keystream;
    const c1 = Uint8Array.from(p1, (b, i) => b ^ stream[i]);
    const c2 = Uint8Array.from(p2, (b, i) => b ^ stream[i]);
    const minLen = Math.min(c1.length, c2.length);
    const xor = Uint8Array.from({length: minLen}, (v, i) => c1[i] ^ c2[i]);
    return {c1, c2, xor};
};

/**
 * Drag a crib across C1 XOR C2 and return readable candidate substrings.
 *
 * @param {Uint8Array} xor
 * @param {string} crib
 * @returns {{offset: number, text: string}[]}
 */
export const wepCribDrag = (xor, crib) => {
    const c = utf8(crib);
    if (!c.length || c.length > xor.length) {
        return [];
    }
    const hits = [];
    for (let pos = 0; pos <= xor.length - c.length; pos++) {
        let printable = true;
        let text = '';
        for (let i = 0; i < c.length; i++) {
            const b = xor[pos + i] ^ c[i];
            if (b < 32 || b > 126) {
                printable = false;
                break;
            }
            text += String.fromCharCode(b);
        }
        if (printable) {
            hits.push({offset: pos, text});
        }
    }
    return hits;
};

/**
 * Compute a deterministic teaching WPA2 PTK and EAPOL Message 2 MIC from passphrase + handshake parameters.
 *
 * @param {string} passphrase
 * @param {Object} hs {ssid, apMac, staMac, anonce, snonce}
 * @returns {{pmk: string, ptk: string, mic: string}}
 */
export const wpa2Mic = (passphrase, hs) => {
    const pmk = sha256(utf8(`PMK|${hs.ssid}|${passphrase}`));
    const ptk = sha256(utf8(`PTK|${pmk}|${hs.apMac}|${hs.staMac}|${hs.anonce}|${hs.snonce}`));
    const mic = sha256(utf8(`MIC|${ptk}|EAPOL-M2|${hs.snonce}`)).slice(0, 32);
    return {pmk, ptk, mic};
};

/**
 * Run a dictionary attack against a captured WPA2 4-way handshake MIC.
 *
 * @param {Object} hs {ssid, apMac, staMac, anonce, snonce, mic}
 * @param {string[]} words optional custom list
 * @returns {{found: string|null, tried: number}}
 */
export const wpa2Crack = (hs, words = WORDLIST) => {
    let tried = 0;
    const target = String(hs.mic || '').trim().toLowerCase();
    for (const w of words) {
        tried++;
        if (wpa2Mic(w, hs).mic === target) {
            return {found: w, tried};
        }
    }
    return {found: null, tried};
};

/**
 * Modular exponentiation for small teaching Diffie-Hellman in TLS 1.3.
 *
 * @param {bigint} base
 * @param {bigint} exp
 * @param {bigint} mod
 * @returns {bigint}
 */
const modPow = (base, exp, mod) => {
    let r = 1n;
    let b = ((base % mod) + mod) % mod;
    let e = exp;
    while (e > 0n) {
        if (e & 1n) {
            r = (r * b) % mod;
        }
        b = (b * b) % mod;
        e >>= 1n;
    }
    return r;
};

/**
 * Simulate a TLS 1.3 handshake with certificate verification and session key derivation.
 *
 * @param {Object} opts {host, certSample, clientSecret, serverSecret}
 * @returns {{ok: boolean, steps: string[], sessionKey: string, issues: string[]}}
 */
export const tls13Handshake = (opts) => {
    const p = 467n;
    const g = 2n;
    const a = BigInt(Math.max(2, Number(opts.clientSecret) || 19));
    const b = BigInt(Math.max(2, Number(opts.serverSecret) || 37));
    const pubA = modPow(g, a, p);
    const pubB = modPow(g, b, p);
    const shared = modPow(pubB, a, p);
    const host = String(opts.host || 'portal.school.example').trim();
    const pem = SAMPLE_CERTS[opts.certSample] || SAMPLE_CERTS.valid;
    const cert = parseX509(pemToDer(pem));
    const check = verifyX509(cert, host, '2026-12-06', SAMPLE_CRL);
    const transcript = sha256(utf8(`TLS1.3|${host}|${pubA}|${pubB}|${cert.fingerprint}`));
    const sessionKey = sha256(utf8(`HKDF|${shared}|${transcript}`)).slice(0, 32);
    const steps = [
        `1. Client -> Server: ClientHello (TLS 1.3, SNI=${host}, key_share=${pubA})`,
        `2. Server -> Client: ServerHello (TLS_AES_128_GCM_SHA256, key_share=${pubB})`,
        `   Shared secret derived: g^(a*b) mod ${p} = ${shared}`,
        `3. Server -> Client: Certificate (${cert.subjectText}, issuer=${cert.issuer.CN || '-'})`,
        check.ok ?
            '4. Client verifies certificate chain, hostname, validity and CRL: OK' :
            `4. Client ABORTS handshake (TLS alert): ${check.issues.join(', ')}`,
    ];
    if (check.ok) {
        steps.push(`5. Server -> Client: CertificateVerify + Finished (transcript=${transcript.slice(0, 16)}...)`);
        steps.push(`6. Client -> Server: Finished -> Encrypted Application Data (key=${sessionKey})`);
    }
    return {ok: check.ok, steps, sessionKey: check.ok ? sessionKey : '', issues: check.issues};
};

export {hex};
