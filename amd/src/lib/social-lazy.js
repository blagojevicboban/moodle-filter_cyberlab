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
 * Social engineering and digital hygiene: phishing indicators, e-mail authentication headers, certificate checks and TOTP.
 *
 * @module     filter_cyberlab/lib/social-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

/** What really is wrong with the e-mail of the phishing exercise. */
export const PHISHING_TRUTH = {domain: true, link: true, urgency: true, credentials: true, attachment: false, name: false};

/**
 * Compare the indicators a student ticked with the real ones.
 *
 * @param {Object} ticked indicator id => boolean
 * @returns {{found: number, wrong: number, total: number}}
 */
export const scoreIndicators = (ticked) => {
    const ids = Object.keys(PHISHING_TRUTH);
    return {
        found: ids.filter((id) => PHISHING_TRUTH[id] && ticked[id]).length,
        wrong: ids.filter((id) => !PHISHING_TRUTH[id] && ticked[id]).length,
        total: ids.filter((id) => PHISHING_TRUTH[id]).length,
    };
};

/**
 * Header lines with the folded continuation lines joined to the line before them.
 *
 * @param {string} text
 * @returns {string[]}
 */
const unfold = (text) => String(text).split('\n').reduce((out, line) => {
    if (/^\s/.test(line) && out.length) {
        out[out.length - 1] += ' ' + line.trim();
    } else {
        out.push(line.trim());
    }
    return out;
}, []);

const domainOf = (value) => {
    const m = /@([^\s<>;>]+)/.exec(value || '');
    return m ? m[1].toLowerCase() : '';
};

/**
 * Read the authentication headers of a message and judge them.
 *
 * @param {string} text the headers
 * @returns {{from: string, returnPath: string, dkimDomain: string, results: {id: string, ok: boolean, value: string}[]}}
 */
export const judgeAuth = (text) => {
    const lines = unfold(text);
    const header = (name) => (lines.find((l) => l.toLowerCase().startsWith(name + ':')) || '').slice(name.length + 1).trim();
    const auth = header('authentication-results');
    const result = (name) => (new RegExp(`\\b${name}=(\\w+)`, 'i').exec(auth) || [null, 'none'])[1].toLowerCase();
    const from = domainOf(header('from'));
    const returnPath = domainOf(header('return-path'));
    const dkimDomain = ((/header\.d=([^\s;]+)/i.exec(auth)) || [null, ''])[1].toLowerCase();
    const related = (a, b) => a !== '' && b !== '' && (a === b || a.endsWith('.' + b) || b.endsWith('.' + a));
    const [spf, dkim, dmarc] = [result('spf'), result('dkim'), result('dmarc')];
    return {
        from, returnPath, dkimDomain,
        results: [
            {id: 'spf', ok: spf === 'pass', value: spf},
            {id: 'dkim', ok: dkim === 'pass', value: dkim},
            {id: 'dmarc', ok: dmarc === 'pass', value: dmarc},
            {
                id: 'align', value: `${from} / ${returnPath}`,
                ok: related(from, returnPath) && (dkimDomain === '' || related(from, dkimDomain)),
            },
        ],
    };
};

/** The date the certificate exercise is set on, so that the result never changes. */
export const CERT_TODAY = '2026-11-14';

/**
 * Does a host name match a name of a certificate (a wildcard covers exactly one label)?
 *
 * @param {string} host
 * @param {string} name
 * @returns {boolean}
 */
const nameMatches = (host, name) => {
    const [h, n] = [host.toLowerCase(), name.toLowerCase()];
    if (n.startsWith('*.')) {
        const rest = h.split('.').slice(1).join('.');
        return h.split('.').length > 2 && rest === n.slice(2);
    }
    return h === n;
};

/**
 * Check the certificate that a (fake) hot spot shows to the browser.
 *
 * @param {string} text certificate fields, one per line (Subject, Issuer, Not Before, Not After, SAN, Signature)
 * @param {string} host the name of the site the browser wants to reach
 * @returns {{id: string, ok: boolean}[]}
 */
export const checkCertificate = (text, host) => {
    const f = {};
    String(text).split('\n').forEach((line) => {
        const i = line.indexOf(':');
        if (i > 0) {
            f[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim();
        }
    });
    const cn = ((/CN=([^,\s]+)/i.exec(f.subject || '')) || [null, ''])[1];
    const names = [cn].concat((f.san || '').split(/[,\s]+/)).filter((n) => n !== '');
    const [from, to] = [f['not before'] || '', f['not after'] || ''];
    return [
        {id: 'host', ok: String(host).trim() !== '' && names.some((n) => nameMatches(String(host).trim(), n))},
        {id: 'dates', ok: from !== '' && to !== '' && from <= CERT_TODAY && CERT_TODAY <= to},
        {id: 'issuer', ok: (f.issuer || '') !== '' && (f.issuer || '') !== (f.subject || '')},
        {id: 'algorithm', ok: /sha-?(256|384|512)/i.test(f.signature || '')},
    ];
};

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/**
 * Decode a base32 secret (the form an authenticator app stores it in).
 *
 * @param {string} text
 * @returns {Uint8Array|null} null when the text is not valid base32
 */
export const base32Decode = (text) => {
    const clean = String(text).toUpperCase().replace(/[\s=-]/g, '');
    if (clean === '' || /[^A-Z2-7]/.test(clean)) {
        return null;
    }
    const bytes = [];
    let [value, bits] = [0, 0];
    for (const ch of clean) {
        value = value * 32 + BASE32.indexOf(ch);
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            bytes.push(Math.floor(value / 2 ** bits));
            value %= 2 ** bits;
        }
    }
    return Uint8Array.from(bytes);
};

/**
 * Time-based one-time password (RFC 6238 over RFC 4226, HMAC-SHA1).
 *
 * @param {Uint8Array} secret
 * @param {number} seconds Unix time
 * @param {number} digits 6 or 8
 * @param {number} step seconds that one code lives
 * @returns {Promise<{counter: number, hmac: string, code: string, left: number}>}
 */
export const totp = async(secret, seconds, digits = 6, step = 30) => {
    const counter = Math.floor(seconds / step);
    const message = new Uint8Array(8);
    let rest = counter;
    for (let i = 7; i >= 0; i--) {
        message[i] = rest % 256;
        rest = Math.floor(rest / 256);
    }
    const key = await crypto.subtle.importKey('raw', secret, {name: 'HMAC', hash: 'SHA-1'}, false, ['sign']);
    const h = new Uint8Array(await crypto.subtle.sign('HMAC', key, message));
    const o = h[h.length - 1] % 16;
    const binary = (h[o] % 128) * 16777216 + h[o + 1] * 65536 + h[o + 2] * 256 + h[o + 3];
    return {
        counter,
        hmac: Array.from(h, (b) => b.toString(16).padStart(2, '0')).join(''),
        code: String(binary % 10 ** digits).padStart(digits, '0'),
        left: step - (seconds % step),
    };
};
