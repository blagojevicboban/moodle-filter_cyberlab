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
 * Public Key Infrastructure: minimal ASN.1/DER X.509 parser and builder, simulated GnuPG key exchange, and ACME HTTP-01.
 *
 * Pure functions without DOM or external dependencies.
 *
 * @module     filter_cyberlab/lib/pki-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

/* eslint-disable no-bitwise */

import {utf8, hex, toBase64, fromBase64} from './bytes-lazy';
import {sha256} from './hashes-lazy';

/** Known OIDs for X.509 fields, algorithms and extensions. */
export const OIDS = {
    '2.5.4.3': 'CN',
    '2.5.4.6': 'C',
    '2.5.4.10': 'O',
    '2.5.4.11': 'OU',
    '1.2.840.113549.1.1.1': 'rsaEncryption',
    '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
    '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
    '1.2.840.10045.2.1': 'ecPublicKey',
    '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
    '2.5.29.15': 'keyUsage',
    '2.5.29.17': 'subjectAltName',
    '2.5.29.19': 'basicConstraints',
    '2.5.29.37': 'extKeyUsage',
    '1.3.6.1.5.5.7.3.1': 'serverAuth',
    '1.3.6.1.5.5.7.3.2': 'clientAuth',
};

const TEXT_DEC = new TextDecoder();

/**
 * Decode a DER length at offset.
 *
 * @param {Uint8Array} buf
 * @param {number} pos
 * @returns {{len: number, next: number}|null}
 */
const readLength = (buf, pos) => {
    if (pos >= buf.length) {
        return null;
    }
    const first = buf[pos];
    if (first < 0x80) {
        return {len: first, next: pos + 1};
    }
    const count = first & 0x7f;
    if (count === 0 || count > 4 || pos + 1 + count > buf.length) {
        return null;
    }
    let len = 0;
    for (let i = 0; i < count; i++) {
        len = (len << 8) | buf[pos + 1 + i];
    }
    return {len, next: pos + 1 + count};
};

/**
 * Parse one ASN.1 DER TLV node starting at offset.
 *
 * @param {Uint8Array} buf
 * @param {number} offset
 * @returns {Object|null}
 */
export const parseAsn1 = (buf, offset = 0) => {
    if (offset >= buf.length) {
        return null;
    }
    const tag = buf[offset];
    const l = readLength(buf, offset + 1);
    if (!l || l.next + l.len > buf.length) {
        return null;
    }
    const start = l.next;
    const end = start + l.len;
    const constructed = (tag & 0x20) !== 0;
    const node = {tag, start, end, bytes: buf.slice(start, end), children: []};
    if (constructed) {
        let p = start;
        while (p < end) {
            const child = parseAsn1(buf, p);
            if (!child) {
                return null;
            }
            node.children.push(child);
            p = child.end;
        }
    }
    return node;
};

/**
 * Decode an ASN.1 OBJECT IDENTIFIER byte array to dotted notation.
 *
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export const decodeOid = (bytes) => {
    if (!bytes.length) {
        return '';
    }
    const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40];
    let val = 0;
    for (let i = 1; i < bytes.length; i++) {
        val = (val << 7) | (bytes[i] & 0x7f);
        if ((bytes[i] & 0x80) === 0) {
            parts.push(val);
            val = 0;
        }
    }
    return parts.join('.');
};

/**
 * Decode UTCTime (0x17) or GeneralizedTime (0x18) into ISO YYYY-MM-DD HH:MM:SSZ.
 *
 * @param {Object} node
 * @returns {string}
 */
export const decodeTime = (node) => {
    const s = TEXT_DEC.decode(node.bytes);
    if (node.tag === 0x17 && s.length >= 12) {
        const yy = Number(s.slice(0, 2));
        const year = yy >= 50 ? 1900 + yy : 2000 + yy;
        return `${year}-${s.slice(2, 4)}-${s.slice(4, 6)} ${s.slice(6, 8)}:${s.slice(8, 10)}:${s.slice(10, 12)}Z`;
    }
    if (node.tag === 0x18 && s.length >= 14) {
        return `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)} ${s.slice(8, 10)}:${s.slice(10, 12)}:${s.slice(12, 14)}Z`;
    }
    return s;
};

/**
 * Parse a Distinguished Name (SEQUENCE of SET of SEQUENCE {OID, Value}).
 *
 * @param {Object} node
 * @returns {Object} map of short name (CN, O, C, OU) to value
 */
const parseName = (node) => {
    const out = {};
    (node.children || []).forEach((setNode) => {
        const seq = setNode.children && setNode.children[0];
        if (!seq || seq.children.length < 2) {
            return;
        }
        const oid = decodeOid(seq.children[0].bytes);
        const label = OIDS[oid] || oid;
        out[label] = TEXT_DEC.decode(seq.children[1].bytes);
    });
    return out;
};

const formatDn = (dn) => Object.entries(dn).map(([k, v]) => `${k}=${v}`).join(', ');

/**
 * Parse X.509 v3 extensions from the [3] EXPLICIT wrapper.
 *
 * @param {Object} extWrapper
 * @returns {{san: string[], keyUsage: string[], extKeyUsage: string[], isCa: boolean}}
 */
const parseExtensions = (extWrapper) => {
    const info = {san: [], keyUsage: [], extKeyUsage: [], isCa: false};
    const seq = extWrapper && extWrapper.children[0];
    if (!seq) {
        return info;
    }
    seq.children.forEach((ext) => {
        if (!ext.children || ext.children.length < 2) {
            return;
        }
        const oid = decodeOid(ext.children[0].bytes);
        const oct = ext.children[ext.children.length - 1];
        const inner = parseAsn1(oct.bytes, 0);
        if (!inner) {
            return;
        }
        if (oid === '2.5.29.17') {
            inner.children.forEach((n) => {
                if (n.tag === 0x82) {
                    info.san.push(TEXT_DEC.decode(n.bytes));
                }
            });
        } else if (oid === '2.5.29.19') {
            info.isCa = inner.children.some((c) => c.tag === 0x01 && c.bytes[0] !== 0);
        } else if (oid === '2.5.29.37') {
            inner.children.forEach((c) => {
                const name = OIDS[decodeOid(c.bytes)] || decodeOid(c.bytes);
                info.extKeyUsage.push(name);
            });
        } else if (oid === '2.5.29.15' && inner.bytes.length >= 2) {
            const b = inner.bytes[1];
            const names = ['digitalSignature', 'nonRepudiation', 'keyEncipherment', 'dataEncipherment',
                'keyAgreement', 'keyCertSign', 'cRLSign'];
            names.forEach((n, idx) => {
                if (b & (0x80 >> idx)) {
                    info.keyUsage.push(n);
                }
            });
        }
    });
    return info;
};

/**
 * Convert PEM text to DER bytes.
 *
 * @param {string} pem
 * @returns {Uint8Array|null}
 */
export const pemToDer = (pem) => {
    const cleaned = String(pem || '').replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
    if (!cleaned) {
        return null;
    }
    return fromBase64(cleaned);
};

/**
 * Convert DER bytes to PEM text.
 *
 * @param {Uint8Array} der
 * @param {string} label
 * @returns {string}
 */
export const derToPem = (der, label = 'CERTIFICATE') => {
    const b64 = toBase64(der);
    const lines = b64.match(/.{1,64}/g) || [];
    return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----`;
};

/**
 * Parse a DER-encoded X.509 certificate into structured fields.
 *
 * @param {Uint8Array} der
 * @returns {Object|null}
 */
export const parseX509 = (der) => {
    if (!der || !der.length) {
        return null;
    }
    const root = parseAsn1(der, 0);
    if (!root || root.tag !== 0x30 || root.children.length < 3) {
        return null;
    }
    const tbs = root.children[0];
    if (!tbs || tbs.tag !== 0x30 || tbs.children.length < 6) {
        return null;
    }
    let idx = 0;
    let version = 1;
    if (tbs.children[0].tag === 0xa0 && tbs.children[0].children[0]) {
        version = (tbs.children[0].children[0].bytes[0] || 0) + 1;
        idx = 1;
    }
    if (tbs.children.length < idx + 6) {
        return null;
    }
    const serial = hex(tbs.children[idx].bytes);
    const sigOid = decodeOid((tbs.children[idx + 1].children[0] || {bytes: new Uint8Array()}).bytes);
    const issuer = parseName(tbs.children[idx + 2]);
    const validity = tbs.children[idx + 3];
    const notBefore = validity.children[0] ? decodeTime(validity.children[0]) : '';
    const notAfter = validity.children[1] ? decodeTime(validity.children[1]) : '';
    const subject = parseName(tbs.children[idx + 4]);
    const spki = tbs.children[idx + 5];
    const pkOid = decodeOid(((spki.children[0] && spki.children[0].children[0]) || {bytes: new Uint8Array()}).bytes);
    const extNode = tbs.children.slice(idx + 6).find((c) => c.tag === 0xa3);
    const extensions = parseExtensions(extNode);
    const fingerprint = sha256(der);
    return {
        version,
        serial,
        signatureAlgorithm: OIDS[sigOid] || sigOid,
        issuer,
        issuerText: formatDn(issuer),
        subject,
        subjectText: formatDn(subject),
        notBefore,
        notAfter,
        publicKeyAlgorithm: OIDS[pkOid] || pkOid,
        extensions,
        fingerprint,
        selfSigned: formatDn(issuer) === formatDn(subject),
    };
};

// --- Minimal DER encoder to synthesize real spec-valid X.509 v3 teaching certificates ---

const concat = (...arrays) => {
    const total = arrays.reduce((s, a) => s + a.length, 0);
    const out = new Uint8Array(total);
    let p = 0;
    arrays.forEach((a) => {
        out.set(a, p);
        p += a.length;
    });
    return out;
};

const derLen = (n) => {
    if (n < 0x80) {
        return Uint8Array.of(n);
    }
    if (n < 0x100) {
        return Uint8Array.of(0x81, n);
    }
    return Uint8Array.of(0x82, (n >> 8) & 0xff, n & 0xff);
};

const tlv = (tag, body) => concat(Uint8Array.of(tag), derLen(body.length), body);

const encodeOid = (oid) => {
    const parts = oid.split('.').map(Number);
    const bytes = [parts[0] * 40 + parts[1]];
    for (let i = 2; i < parts.length; i++) {
        let v = parts[i];
        const stack = [v & 0x7f];
        v >>= 7;
        while (v > 0) {
            stack.push((v & 0x7f) | 0x80);
            v >>= 7;
        }
        bytes.push(...stack.reverse());
    }
    return tlv(0x06, Uint8Array.from(bytes));
};

const encodeDn = (entries) => tlv(0x30, concat(...entries.map(([oid, val]) =>
    tlv(0x31, tlv(0x30, concat(encodeOid(oid), tlv(0x0c, utf8(val))))))));

const encodeAlg = (oid) => tlv(0x30, concat(encodeOid(oid), tlv(0x05, new Uint8Array())));

/**
 * Build a spec-valid DER X.509 v3 certificate for teaching samples.
 *
 * @param {Object} spec
 * @returns {Uint8Array}
 */
export const buildSampleCert = (spec) => {
    const ver = tlv(0xa0, tlv(0x02, Uint8Array.of(2)));
    const serialBytes = Uint8Array.from(spec.serial.match(/.{1,2}/g).map((b) => parseInt(b, 16)));
    const serial = tlv(0x02, serialBytes);
    const sigAlg = encodeAlg(spec.sigOid || '1.2.840.113549.1.1.11');
    const issuer = encodeDn(spec.issuer);
    const validity = tlv(0x30, concat(tlv(0x17, utf8(spec.notBefore)), tlv(0x17, utf8(spec.notAfter))));
    const subject = encodeDn(spec.subject);
    const spki = tlv(0x30, concat(encodeAlg('1.2.840.113549.1.1.1'),
        tlv(0x03, concat(Uint8Array.of(0), utf8('TEACHING-RSA-PUBKEY-' + spec.serial)))));
    const exts = [];
    if (spec.san && spec.san.length) {
        const sanSeq = tlv(0x30, concat(...spec.san.map((d) => tlv(0x82, utf8(d)))));
        exts.push(tlv(0x30, concat(encodeOid('2.5.29.17'), tlv(0x04, sanSeq))));
    }
    if (spec.isCa) {
        const bc = tlv(0x30, tlv(0x01, Uint8Array.of(0xff)));
        exts.push(tlv(0x30, concat(encodeOid('2.5.29.19'), tlv(0x04, bc))));
    }
    if (spec.eku && spec.eku.length) {
        const ekuSeq = tlv(0x30, concat(...spec.eku.map(encodeOid)));
        exts.push(tlv(0x30, concat(encodeOid('2.5.29.37'), tlv(0x04, ekuSeq))));
    }
    const extWrap = tlv(0xa3, tlv(0x30, concat(...exts)));
    const tbs = tlv(0x30, concat(ver, serial, sigAlg, issuer, validity, subject, spki, extWrap));
    const sig = tlv(0x03, concat(Uint8Array.of(0), utf8(sha256(tbs).slice(0, 32))));
    return tlv(0x30, concat(tbs, sigAlg, sig));
};

const ROOT_CA_DN = [['2.5.4.6', 'RS'], ['2.5.4.10', 'School Root CA'], ['2.5.4.3', 'School Root CA']];

/** Revoked certificate serials in the simulated CRL. */
export const SAMPLE_CRL = ['03a1b2c3'];

/** Built-in X.509 v3 sample certificates in PEM format. */
export const SAMPLE_CERTS = {
    valid: derToPem(buildSampleCert({
        serial: '01f4a201',
        issuer: ROOT_CA_DN,
        subject: [['2.5.4.6', 'RS'], ['2.5.4.10', 'Technical School'], ['2.5.4.3', 'portal.school.example']],
        notBefore: '250101000000Z',
        notAfter: '281231235959Z',
        san: ['portal.school.example', 'www.portal.school.example'],
        eku: ['1.3.6.1.5.5.7.3.1'],
    })),
    expired: derToPem(buildSampleCert({
        serial: '02b8e910',
        issuer: ROOT_CA_DN,
        subject: [['2.5.4.6', 'RS'], ['2.5.4.10', 'Technical School'], ['2.5.4.3', 'portal.school.example']],
        notBefore: '210101000000Z',
        notAfter: '231231235959Z',
        san: ['portal.school.example'],
        eku: ['1.3.6.1.5.5.7.3.1'],
    })),
    revoked: derToPem(buildSampleCert({
        serial: '03a1b2c3',
        issuer: ROOT_CA_DN,
        subject: [['2.5.4.6', 'RS'], ['2.5.4.10', 'Technical School'], ['2.5.4.3', 'portal.school.example']],
        notBefore: '250101000000Z',
        notAfter: '281231235959Z',
        san: ['portal.school.example'],
        eku: ['1.3.6.1.5.5.7.3.1'],
    })),
    fake: derToPem(buildSampleCert({
        serial: '04dead01',
        sigOid: '1.2.840.113549.1.1.5',
        issuer: [['2.5.4.3', 'Free WiFi Portal']],
        subject: [['2.5.4.3', 'Free WiFi Portal']],
        notBefore: '250101000000Z',
        notAfter: '281231235959Z',
        san: ['evil-login.example'],
        eku: ['1.3.6.1.5.5.7.3.1'],
    })),
};

/**
 * Evaluate a parsed X.509 certificate against a host, date and CRL.
 *
 * @param {Object} cert parsed from parseX509
 * @param {string} host expected hostname
 * @param {string} today YYYY-MM-DD
 * @param {string[]} crl revoked serials (hex)
 * @returns {{ok: boolean, issues: string[], chain: string[]}}
 */
export const verifyX509 = (cert, host, today = '2026-12-06', crl = SAMPLE_CRL) => {
    const issues = [];
    const target = String(host || '').trim().toLowerCase();
    const names = [cert.subject.CN || '', ...(cert.extensions.san || [])].map((n) => n.toLowerCase()).filter(Boolean);
    if (target && !names.includes(target)) {
        issues.push('host');
    }
    if (cert.notAfter && today > cert.notAfter.slice(0, 10)) {
        issues.push('expired');
    }
    if (cert.selfSigned) {
        issues.push('selfsigned');
    }
    if (cert.issuer.CN !== 'School Root CA') {
        issues.push('untrusted_ca');
    }
    if (crl.includes(cert.serial.toLowerCase())) {
        issues.push('revoked');
    }
    if (cert.signatureAlgorithm.toLowerCase().includes('sha1')) {
        issues.push('weak_sig');
    }
    const chain = cert.selfSigned ? [cert.subjectText] : [cert.subjectText, cert.issuerText];
    return {ok: issues.length === 0, issues, chain};
};

// --- Simulated GnuPG key exchange (deterministic teaching model) ---

/**
 * Generate a deterministic teaching PGP keypair for a user identity.
 *
 * @param {string} identity e.g. "Alice <alice@school.example>"
 * @returns {{identity: string, keyId: string, fingerprint: string, publicArmor: string, secret: string}}
 */
export const gpgKeypair = (identity) => {
    const id = String(identity || 'Student <student@school.example>').trim();
    const fp = sha256(utf8('CYBERLAB-PGP-PUB|' + id)).toUpperCase();
    const secret = sha256(utf8('CYBERLAB-PGP-SEC|' + id));
    const keyId = fp.slice(-16);
    const body = toBase64(utf8(JSON.stringify({v: 1, id, fp})));
    const publicArmor = `-----BEGIN PGP PUBLIC KEY BLOCK-----\n${body}\n-----END PGP PUBLIC KEY BLOCK-----`;
    return {identity: id, keyId, fingerprint: fp, publicArmor, secret};
};

/**
 * Create a clearsigned PGP message.
 *
 * @param {Object} keypair
 * @param {string} message
 * @returns {string}
 */
export const gpgSign = (keypair, message) => {
    const sig = sha256(utf8(keypair.fingerprint + '|' + String(message))).slice(0, 32);
    return `-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n${message}\n` +
        `-----BEGIN PGP SIGNATURE-----\nKeyID: ${keypair.keyId}\nSig: ${sig}\n-----END PGP SIGNATURE-----`;
};

/**
 * Verify a clearsigned PGP message against a public keypair.
 *
 * @param {Object} keypair
 * @param {string} signed
 * @returns {{ok: boolean, message: string}}
 */
export const gpgVerify = (keypair, signed) => {
    const re = new RegExp(
        '-----BEGIN PGP SIGNED MESSAGE-----\\nHash: SHA256\\n\\n([\\s\\S]*?)\\n' +
        '-----BEGIN PGP SIGNATURE-----\\nKeyID: ([0-9A-F]+)\\nSig: ([0-9a-f]+)\\n-----END PGP SIGNATURE-----'
    );
    const m = String(signed || '').match(re);
    if (!m) {
        return {ok: false, message: ''};
    }
    const expected = sha256(utf8(keypair.fingerprint + '|' + m[1])).slice(0, 32);
    return {ok: m[2] === keypair.keyId && m[3] === expected, message: m[1]};
};

/**
 * Encrypt a message for a recipient's public key (teaching stream XOR with key fingerprint).
 *
 * @param {Object} recipient
 * @param {string} message
 * @returns {string}
 */
export const gpgEncrypt = (recipient, message) => {
    const plain = utf8(String(message));
    const mask = utf8(sha256(utf8('ENC|' + recipient.fingerprint)));
    const cipher = Uint8Array.from(plain, (b, i) => b ^ mask[i % mask.length]);
    return `-----BEGIN PGP MESSAGE-----\nTo: ${recipient.keyId}\n${toBase64(cipher)}\n-----END PGP MESSAGE-----`;
};

/**
 * Decrypt a teaching PGP message with the recipient's keypair.
 *
 * @param {Object} keypair
 * @param {string} armored
 * @returns {{ok: boolean, message: string}}
 */
export const gpgDecrypt = (keypair, armored) => {
    const re = /-----BEGIN PGP MESSAGE-----\nTo: ([0-9A-F]+)\n([A-Za-z0-9+/=]+)\n-----END PGP MESSAGE-----/;
    const m = String(armored || '').match(re);
    if (!m || m[1] !== keypair.keyId) {
        return {ok: false, message: ''};
    }
    const cipher = fromBase64(m[2]);
    if (!cipher) {
        return {ok: false, message: ''};
    }
    const mask = utf8(sha256(utf8('ENC|' + keypair.fingerprint)));
    const plain = Uint8Array.from(cipher, (b, i) => b ^ mask[i % mask.length]);
    return {ok: true, message: TEXT_DEC.decode(plain)};
};

// --- ACME / Let's Encrypt HTTP-01 simulation ---

/**
 * Compute expected ACME HTTP-01 challenge parameters for a domain.
 *
 * @param {string} domain
 * @returns {{domain: string, token: string, thumbprint: string, keyAuth: string, urlPath: string}}
 */
export const acmeChallenge = (domain) => {
    const d = String(domain || 'shop.school.example').trim().toLowerCase();
    const token = sha256(utf8('ACME-TOKEN|' + d)).slice(0, 24);
    const thumbprint = sha256(utf8('ACME-ACCOUNT|' + d)).slice(0, 16);
    return {
        domain: d,
        token,
        thumbprint,
        keyAuth: `${token}.${thumbprint}`,
        urlPath: `/.well-known/acme-challenge/${token}`,
    };
};

/**
 * Validate a student's HTTP-01 placement and issue a certificate when valid.
 *
 * @param {string} domain
 * @param {string} placedPath
 * @param {string} placedBody
 * @returns {{ok: boolean, reason: string, challenge: Object, pem: string}}
 */
export const acmeVerify = (domain, placedPath, placedBody) => {
    const ch = acmeChallenge(domain);
    const path = String(placedPath || '').trim();
    const body = String(placedBody || '').trim();
    if (path !== ch.urlPath) {
        return {ok: false, reason: 'path', challenge: ch, pem: ''};
    }
    if (body !== ch.keyAuth) {
        return {ok: false, reason: 'body', challenge: ch, pem: ''};
    }
    const pem = derToPem(buildSampleCert({
        serial: ch.token.slice(0, 8),
        issuer: [['2.5.4.6', 'US'], ['2.5.4.10', "Let's Encrypt (Sim)"], ['2.5.4.3', 'R3 (Sim)']],
        subject: [['2.5.4.3', ch.domain]],
        notBefore: '261206000000Z',
        notAfter: '270306000000Z',
        san: [ch.domain],
        eku: ['1.3.6.1.5.5.7.3.1'],
    }));
    return {ok: true, reason: 'ok', challenge: ch, pem};
};
