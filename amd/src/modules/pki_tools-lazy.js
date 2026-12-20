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
 * PKI tools: X.509 certificate inspector (ASN.1/DER), GnuPG key exchange simulation, and Let's Encrypt ACME HTTP-01.
 *
 * @module     filter_cyberlab/modules/pki_tools-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {
    SAMPLE_CERTS, SAMPLE_CRL, pemToDer, parseX509, verifyX509,
    gpgKeypair, gpgSign, gpgVerify, gpgEncrypt, gpgDecrypt,
    acmeChallenge, acmeVerify,
} from '../lib/pki-lazy';
import {textField, lineField, selectField, output, failed} from './fields-lazy';

const CERT_SAMPLES = [
    ['valid', 'pki_sample_valid'],
    ['expired', 'pki_sample_expired'],
    ['revoked', 'pki_sample_revoked'],
    ['fake', 'pki_sample_fake'],
    ['custom', 'pki_sample_custom'],
];

const GPG_ACTIONS = [
    ['sign', 'pki_gpg_sign'],
    ['encrypt', 'pki_gpg_encrypt'],
    ['verify_partner', 'pki_gpg_verify_partner'],
];

const x509Tool = (p) => ({
    fields: [
        selectField(p, 'sample', 'label_pki_sample', CERT_SAMPLES),
        lineField(p, 'host', 'label_host', 'portal.school.example'),
        textField(p, 'pem', 'label_pki_pem', ''),
        {name: 'file', label: 'label_file', type: 'file'},
    ],
    outputs: [
        output('fields', 'label_pki_fields'),
        output('chain', 'label_pki_chain'),
        output('formats', 'label_pki_formats'),
    ],
    keys: [
        'pki_bad_cert', 'pki_valid', 'pki_issues', 'pki_issue_host', 'pki_issue_expired',
        'pki_issue_selfsigned', 'pki_issue_untrusted_ca', 'pki_issue_revoked', 'pki_issue_weak_sig',
        'pki_formats_note',
    ],
    compute: (v, t) => {
        let der = null;
        if (v.file) {
            const asText = new TextDecoder().decode(v.file);
            der = asText.includes('BEGIN CERTIFICATE') ? pemToDer(asText) : v.file;
        } else if (v.sample === 'custom') {
            der = pemToDer(v.pem);
        } else {
            der = pemToDer(SAMPLE_CERTS[v.sample] || SAMPLE_CERTS.valid);
        }
        const cert = parseX509(der);
        if (!cert) {
            return failed('pki_bad_cert');
        }
        const check = verifyX509(cert, v.host, '2026-12-06', SAMPLE_CRL);
        const lines = [
            `Version: v${cert.version}`,
            `Serial: ${cert.serial}`,
            `Subject: ${cert.subjectText}`,
            `Issuer: ${cert.issuerText}`,
            `Valid: ${cert.notBefore} -> ${cert.notAfter}`,
            `Signature: ${cert.signatureAlgorithm}`,
            `Public Key: ${cert.publicKeyAlgorithm}`,
            `SAN: ${cert.extensions.san.join(', ') || '-'}`,
            `EKU: ${cert.extensions.extKeyUsage.join(', ') || '-'}`,
            `SHA-256: ${cert.fingerprint}`,
        ];
        const chainLines = [
            ...check.chain.map((c, i) => `${i === 0 ? '[Leaf]' : '[CA]  '} ${c}`),
            `CRL revoked serials: ${SAMPLE_CRL.join(', ')}`,
        ];
        const status = check.ok ?
            {key: 'pki_valid', ok: true} :
            {key: 'pki_issues', a: check.issues.map((code) => t('pki_issue_' + code)).join('; '), ok: false};
        return {
            outputs: {fields: lines.join('\n'), chain: chainLines.join('\n'), formats: t('pki_formats_note')},
            status,
        };
    },
});

const gpgTool = (p) => ({
    fields: [
        lineField(p, 'me', 'label_pki_me', 'Alice <alice@school.example>'),
        lineField(p, 'partner', 'label_pki_partner', 'Bob <bob@school.example>'),
        selectField(p, 'action', 'label_pki_action', GPG_ACTIONS),
        textField(p, 'message', 'label_message', 'Lab report approved.'),
    ],
    outputs: [
        output('pubkey', 'label_pki_pubkey'),
        output('result', 'label_result'),
        output('check', 'label_check'),
    ],
    keys: ['pki_gpg_ok', 'pki_gpg_bad', 'pki_gpg_decrypted'],
    compute: (v, t) => {
        const me = gpgKeypair(v.me);
        const partner = gpgKeypair(v.partner);
        const pubText = `Fingerprint: ${me.fingerprint}\nKey ID: ${me.keyId}\n\n${me.publicArmor}`;
        if (v.action === 'sign') {
            const signed = gpgSign(me, v.message);
            const ver = gpgVerify(me, signed);
            return {
                outputs: {pubkey: pubText, result: signed, check: ver.ok ? t('pki_gpg_ok', me.keyId) : t('pki_gpg_bad')},
                status: {key: ver.ok ? 'pki_gpg_ok' : 'pki_gpg_bad', a: me.keyId, ok: ver.ok},
            };
        }
        if (v.action === 'encrypt') {
            const enc = gpgEncrypt(partner, v.message);
            const dec = gpgDecrypt(partner, enc);
            return {
                outputs: {pubkey: pubText, result: enc, check: dec.ok ? t('pki_gpg_decrypted', dec.message) : t('pki_gpg_bad')},
                status: {key: dec.ok ? 'pki_gpg_ok' : 'pki_gpg_bad', a: partner.keyId, ok: dec.ok},
            };
        }
        const partnerSigned = gpgSign(partner, v.message);
        const ver = gpgVerify(partner, partnerSigned);
        return {
            outputs: {pubkey: partner.publicArmor, result: partnerSigned,
                check: ver.ok ? t('pki_gpg_ok', partner.keyId) : t('pki_gpg_bad')},
            status: {key: ver.ok ? 'pki_gpg_ok' : 'pki_gpg_bad', a: partner.keyId, ok: ver.ok},
        };
    },
});

const acmeTool = (p) => ({
    fields: [
        lineField(p, 'domain', 'label_pki_domain', 'portal.school.example'),
        lineField(p, 'path', 'label_pki_acme_path', '/.well-known/acme-challenge/'),
        lineField(p, 'body', 'label_pki_acme_body', ''),
    ],
    outputs: [
        output('challenge', 'label_pki_acme_challenge'),
        output('cert', 'label_pki_cert'),
    ],
    keys: ['pki_acme_ok', 'pki_acme_bad_path', 'pki_acme_bad_body'],
    compute: (v) => {
        const ch = acmeChallenge(v.domain);
        const res = acmeVerify(v.domain, v.path, v.body);
        const challengeText = [
            `1. Order domain: ${ch.domain}`,
            `2. HTTP-01 URL:  http://${ch.domain}${ch.urlPath}`,
            `3. Expected body: ${ch.keyAuth}`,
        ].join('\n');
        let statusKey = 'pki_acme_bad_body';
        if (res.ok) {
            statusKey = 'pki_acme_ok';
        } else if (res.reason === 'path') {
            statusKey = 'pki_acme_bad_path';
        }
        return {
            outputs: {challenge: challengeText, cert: res.pem || '-'},
            status: {key: statusKey, a: ch.domain, ok: res.ok},
        };
    },
});

/** PKI tools, by tool name. */
export const TOOLS = {x509: x509Tool, gpg: gpgTool, acme: acmeTool};
