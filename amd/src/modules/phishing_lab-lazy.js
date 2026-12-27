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
 * Social engineering and digital hygiene: a phishing e-mail, e-mail authentication, a fake hot spot certificate and TOTP.
 *
 * @module     filter_cyberlab/modules/phishing_lab-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {PHISHING_TRUTH, scoreIndicators, judgeAuth, checkCertificate, base32Decode, totp} from '../lib/social-lazy';

const INDICATORS = Object.keys(PHISHING_TRUTH);

const emailTool = () => ({
    fields: [{name: 'email', label: 'label_phish_email', type: 'textarea', valueKey: 'phish_email_text', readonly: true}].concat(
        INDICATORS.map((id) => ({name: id, label: 'ind_' + id, type: 'checkbox', value: false}))),
    outputs: [],
    keys: ['phish_status', 'phish_all'],
    compute: (v) => {
        const score = scoreIndicators(v);
        const done = score.found === score.total && score.wrong === 0;
        return {outputs: {}, status: done ? {key: 'phish_all', ok: true} : {key: 'phish_status', a: score, ok: false}};
    },
});

const SAMPLE_HEADERS = [
    'Return-Path: <billing@mail-sender.example>',
    'From: "Acme Bank" <security@acme-bank.example>',
    'Authentication-Results: mx.example.org;',
    ' spf=fail smtp.mailfrom=mail-sender.example;',
    ' dkim=none;',
    ' dmarc=fail (p=none) header.from=acme-bank.example',
].join('\n');

/**
 * One line of a report: the text of a check and its result.
 *
 * @param {Function} t
 * @param {string} prefix key prefix of the check text
 * @param {{id: string, ok: boolean, value: string}} row
 * @returns {string}
 */
const reportLine = (t, prefix, row) =>
    `${t(prefix + row.id)}: ${row.value ? `${row.value}, ` : ''}${t(row.ok ? 'check_pass' : 'check_fail')}`;

const authTool = (p) => ({
    fields: [{name: 'headers', label: 'label_mail_headers', type: 'textarea', value: p.headers || SAMPLE_HEADERS}],
    outputs: [{name: 'report', label: 'label_auth_report'}],
    keys: ['auth_spf', 'auth_dkim', 'auth_dmarc', 'auth_align', 'check_pass', 'check_fail', 'auth_all_pass', 'auth_failed'],
    compute: (v, t) => {
        const {results} = judgeAuth(v.headers);
        const failed = results.filter((r) => !r.ok).length;
        return {
            outputs: {report: results.map((r) => reportLine(t, 'auth_', r)).join('\n')},
            status: failed ? {key: 'auth_failed', a: failed, ok: false} : {key: 'auth_all_pass', ok: true},
        };
    },
});

const SAMPLE_CERT = [
    'Subject: CN=free-wifi.example',
    'Issuer: CN=free-wifi.example',
    'Not Before: 2023-05-01',
    'Not After: 2024-05-01',
    'SAN: free-wifi.example',
    'Signature: sha1WithRSAEncryption',
].join('\n');

const certTool = (p) => ({
    fields: [
        {name: 'host', label: 'label_cert_host', type: 'text', value: p.host || 'bank.example'},
        {name: 'cert', label: 'label_cert', type: 'textarea', value: p.cert || SAMPLE_CERT},
    ],
    outputs: [{name: 'report', label: 'label_cert_report'}],
    keys: ['cert_host', 'cert_dates', 'cert_issuer', 'cert_algorithm', 'check_pass', 'check_fail', 'cert_all_ok', 'cert_failed'],
    compute: (v, t) => {
        const rows = checkCertificate(v.cert, v.host);
        const failed = rows.filter((r) => !r.ok).length;
        return {
            outputs: {report: rows.map((r) => reportLine(t, 'cert_', r)).join('\n')},
            status: failed ? {key: 'cert_failed', a: failed, ok: false} : {key: 'cert_all_ok', ok: true},
        };
    },
});

const totpTool = (p) => ({
    fields: [
        {name: 'secret', label: 'label_totp_secret', type: 'text', value: p.secret || 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'},
        {name: 'time', label: 'label_totp_time', type: 'number', value: p.time === undefined ? 59 : p.time},
        {
            name: 'digits', label: 'label_totp_digits', type: 'select', value: '6',
            options: ['6', '8'].map((value) => ({value, label: 'digits_' + value})),
        },
    ],
    outputs: [
        {name: 'counter', label: 'label_totp_counter'}, {name: 'hmac', label: 'label_totp_hmac'},
        {name: 'code', label: 'label_totp_code'}, {name: 'left', label: 'label_totp_left'},
    ],
    keys: ['totp_ok', 'totp_bad_secret', 'err_numbers'],
    compute: async(v) => {
        const secret = base32Decode(v.secret);
        if (!secret) {
            return {outputs: {}, status: {key: 'totp_bad_secret', ok: false}};
        }
        if (!/^\d{1,12}$/.test(v.time.trim())) {
            return {outputs: {}, status: {key: 'err_numbers', ok: false}};
        }
        const r = await totp(secret, Number(v.time), Number(v.digits));
        const outputs = {counter: String(r.counter), hmac: r.hmac, code: r.code, left: String(r.left)};
        return {outputs, status: {key: 'totp_ok', ok: true}};
    },
});

const TOOLS = {email: emailTool, auth: authTool, cert: certTool, totp: totpTool};

/**
 * Descriptor of the tool.
 *
 * @param {Object} p scenario params
 * @returns {Object}
 */
export const describe = (p) => (TOOLS[p.tool] || emailTool)(p);
