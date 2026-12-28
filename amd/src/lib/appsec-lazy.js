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
 * Simulated web vulnerabilities and their fixes: SQL injection, XSS, JWT, IDOR and cookies (pure functions).
 *
 * @module     filter_cyberlab/lib/appsec-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {runQuery} from './minisql-lazy';

/** Tables of the mock shop. */
export const SHOP_DB = {
    users: {columns: ['id', 'name', 'password', 'role'], rows: [
        [1, 'admin', 'S3cr3t!x', 'admin'], [2, 'alice', 'wonderland', 'user'], [3, 'bob', 'builder', 'user'],
    ]},
    products: {columns: ['id', 'name', 'price'], rows: [
        [1, 'Notebook', 4], [2, 'Pencil', 1], [3, 'Backpack', 25], [4, 'Calculator', 12],
    ]},
};

/**
 * Does the code use a prepared statement: a ? placeholder and no text pasted into the SQL?
 *
 * @param {string} code
 * @returns {boolean}
 */
export const isParameterized = (code) => /\?/.test(code) && !/\$\{|['"]\s*\+|\+\s*['"]/.test(code);

/**
 * The login of the mock shop.
 *
 * @param {string} username
 * @param {string} password
 * @param {boolean} patched true when the code uses a prepared statement
 * @returns {{sql: string, result: Object}}
 */
export const login = (username, password, patched) => {
    if (patched) {
        const sql = 'SELECT * FROM users WHERE name = ? AND password = ?';
        return {sql, result: runQuery(sql, SHOP_DB, [username, password])};
    }
    const sql = `SELECT * FROM users WHERE name = '${username}' AND password = '${password}'`;
    return {sql, result: runQuery(sql, SHOP_DB)};
};

/**
 * The product search of the mock shop.
 *
 * @param {string} term
 * @param {boolean} patched
 * @returns {{sql: string, result: Object}}
 */
export const search = (term, patched) => {
    if (patched) {
        const sql = 'SELECT name, price FROM products WHERE name LIKE ?';
        return {sql, result: runQuery(sql, SHOP_DB, ['%' + term + '%'])};
    }
    const sql = `SELECT name, price FROM products WHERE name LIKE '%${term}%'`;
    return {sql, result: runQuery(sql, SHOP_DB)};
};

/**
 * Escape text for HTML.
 *
 * @param {string} text
 * @returns {string}
 */
export const escapeHtml = (text) => String(text)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

/**
 * Does the code escape output before putting it into HTML?
 *
 * @param {string} code
 * @returns {boolean}
 */
export const escapesOutput = (code) => /escapeHtml\(|htmlspecialchars\(|\.textContent|encodeHTML\(/.test(code);

/**
 * Ways a piece of HTML could run script in a browser.
 *
 * @param {string} html
 * @returns {string[]} vectors found: script, handler, js_url
 */
export const scriptVectors = (html) => {
    const found = [];
    if (/<\s*script\b/i.test(html)) {
        found.push('script');
    }
    if (/<[^>]+\son[a-z]+\s*=/i.test(html)) {
        found.push('handler');
    }
    if (/(href|src|action)\s*=\s*["']?\s*javascript:/i.test(html)) {
        found.push('js_url');
    }
    return found;
};

/**
 * Does a Content-Security-Policy stop injected inline script: a script element, an event handler or a javascript: address?
 *
 * A nonce, a hash or 'strict-dynamic' makes the browser ignore 'unsafe-inline', and injected code does not carry the nonce.
 *
 * @param {string} csp header value, with or without the header name
 * @returns {boolean}
 */
export const cspBlocksInline = (csp) => {
    const value = String(csp).replace(/^\s*content-security-policy\s*:/i, '');
    const directives = Object.fromEntries(value.split(';').map((d) => d.trim()).filter(Boolean).map((d) => {
        const [name, ...values] = d.split(/\s+/);
        return [name.toLowerCase(), values.join(' ').toLowerCase()];
    }));
    const policy = directives['script-src'] ?? directives['default-src'];
    if (policy === undefined) {
        return false;
    }
    return !policy.includes("'unsafe-inline'") || /'nonce-|'sha(256|384|512)-|'strict-dynamic'/.test(policy);
};

const b64urlToText = (part) => {
    const pad = '='.repeat((4 - (part.length % 4)) % 4);
    const binary = atob(part.replace(/-/g, '+').replace(/_/g, '/') + pad);
    return new TextDecoder().decode(Uint8Array.from(binary, (c) => c.charCodeAt(0)));
};

const bytesToB64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, '-').replace(new RegExp('/', 'g'), '_').replace(/[=]+$/, '');

const textToB64url = (text) => bytesToB64url(new TextEncoder().encode(text));

/**
 * HS256 signature of a signing input, base64url.
 *
 * @param {string} secret
 * @param {string} input
 * @returns {Promise<string>}
 */
export const hs256 = async(secret, input) => {
    const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), {name: 'HMAC', hash: 'SHA-256'}, false,
        ['sign']);
    return bytesToB64url(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(input)));
};

/**
 * Build a token from a header and payload (objects) and a signature (text, may be empty).
 *
 * @param {Object} header
 * @param {Object} payload
 * @param {string} signature already base64url
 * @returns {string}
 */
export const buildToken = (header, payload, signature) =>
    `${textToB64url(JSON.stringify(header))}.${textToB64url(JSON.stringify(payload))}.${signature}`;

/**
 * Sign a token with HS256 and a secret.
 *
 * @param {Object} header
 * @param {Object} payload
 * @param {string} secret
 * @returns {Promise<string>}
 */
export const signToken = async(header, payload, secret) => {
    const unsigned = buildToken(header, payload, '').slice(0, -1);
    return `${unsigned}.${await hs256(secret, unsigned)}`;
};

/**
 * Decode a token without checking it.
 *
 * @param {string} token
 * @returns {{header: Object, payload: Object, signature: string}|null}
 */
export const decodeToken = (token) => {
    const parts = String(token).trim().split('.');
    if (parts.length !== 3) {
        return null;
    }
    try {
        return {header: JSON.parse(b64urlToText(parts[0])), payload: JSON.parse(b64urlToText(parts[1])), signature: parts[2]};
    } catch (e) {
        return null;
    }
};

/** Secrets an attacker tries first against a signed token. */
export const COMMON_SECRETS = ['secret', 'password', '123456', 'changeme', 'secret123', 'admin', 'jwtsecret', 'qwerty', 'letmein',
    'key'];

/**
 * Try the common secrets against a token signed with HS256.
 *
 * @param {string} token
 * @returns {Promise<string|null>} the secret found
 */
export const crackSecret = async(token) => {
    const parts = String(token).split('.');
    if (parts.length !== 3) {
        return null;
    }
    for (const secret of COMMON_SECRETS) {
        if (await hs256(secret, `${parts[0]}.${parts[1]}`) === parts[2]) {
            return secret;
        }
    }
    return null;
};

/**
 * Does the server code verify the signature with a fixed algorithm and never accept alg none?
 *
 * @param {string} code
 * @returns {boolean}
 */
export const verifiesToken = (code) => /verify\(/.test(code) && /algorithms\s*:\s*\[\s*['"]HS256['"]\s*\]/.test(code) &&
    !/['"]none['"]/i.test(code);

/**
 * What the mock server decides about a token.
 *
 * @param {string} token
 * @param {string} serverSecret
 * @param {boolean} patched
 * @returns {Promise<{accepted: boolean, claims?: Object}>}
 */
export const serverCheck = async(token, serverSecret, patched) => {
    const t = decodeToken(token);
    if (!t) {
        return {accepted: false};
    }
    const alg = String(t.header.alg || '');
    if (!patched && alg.toLowerCase() === 'none') {
        return {accepted: true, claims: t.payload};
    }
    if (alg !== 'HS256') {
        return {accepted: false};
    }
    const parts = String(token).trim().split('.');
    const ok = await hs256(serverSecret, `${parts[0]}.${parts[1]}`) === t.signature;
    return ok ? {accepted: true, claims: t.payload} : {accepted: false};
};

/** Invoices of the mock shop (IDOR). */
export const INVOICES = [
    {id: 101, owner: 'alice', total: 40, item: 'Notebooks'},
    {id: 102, owner: 'bob', total: 125, item: 'Laptop bag'},
    {id: 103, owner: 'alice', total: 12, item: 'Pencils'},
    {id: 104, owner: 'carol', total: 980, item: 'Tablet'},
];

/**
 * Does the code check who owns the record: owner === user, or a guard that refuses when owner !== user?
 *
 * @param {string} code
 * @returns {boolean}
 */
export const checksOwner = (code) => {
    const user = '(?:user|currentUser|session\\.user)\\b';
    const compare = (op) => `(?:\\bowner\\s*${op}\\s*${user}|\\b${user}\\s*${op}\\s*(?:\\w+\\.)?owner\\b)`;
    const refuse = '(?:throw\\b|return\\b(?!\\s*\\(?\\s*invoice\\b))';
    const guard = new RegExp(`if\\s*\\([^{};]*${compare('!={1,2}')}[^{};]*\\)\\s*\\{?\\s*${refuse}`);
    return new RegExp(compare('={2,3}')).test(code) || guard.test(code);
};

/**
 * The mock invoice endpoint.
 *
 * @param {string} user logged-in user
 * @param {number} id requested invoice
 * @param {boolean} patched
 * @returns {{status: number, body: Object|null}}
 */
export const fetchInvoice = (user, id, patched) => {
    const invoice = INVOICES.find((i) => i.id === id);
    if (!invoice) {
        return {status: 404, body: null};
    }
    if (patched && invoice.owner !== user) {
        return {status: 403, body: null};
    }
    return {status: 200, body: invoice};
};

/**
 * Read a Set-Cookie header.
 *
 * @param {string} header
 * @returns {{name: string, httpOnly: boolean, secure: boolean, sameSite: string}|null}
 */
export const parseCookie = (header) => {
    const text = String(header).replace(/^\s*set-cookie\s*:/i, '').trim();
    const [pair, ...attrs] = text.split(';').map((p) => p.trim());
    if (!pair || !pair.includes('=')) {
        return null;
    }
    const lower = attrs.map((a) => a.toLowerCase());
    const same = lower.find((a) => a.startsWith('samesite='));
    return {
        name: pair.split('=')[0],
        httpOnly: lower.includes('httponly'),
        secure: lower.includes('secure'),
        sameSite: same ? same.split('=')[1] : '',
    };
};
