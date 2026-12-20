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
 * Simulated logs, header analysis and payload decoding for the forensics exercises (pure functions).
 *
 * @module     filter_cyberlab/lib/forensics-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

/**
 * A small deterministic random generator (mulberry32), so every student sees the same logs.
 *
 * @param {number} seed
 * @returns {Function} returns a number in [0, 1)
 */
const rng = (seed) => {
    let a = seed;
    return () => {
        a = (a + 0x6D2B79F5) | 0; // eslint-disable-line no-bitwise
        let t = Math.imul(a ^ (a >>> 15), 1 | a); // eslint-disable-line no-bitwise
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; // eslint-disable-line no-bitwise
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296; // eslint-disable-line no-bitwise
    };
};

const pad = (n) => String(n).padStart(2, '0');
const pick = (rand, list) => list[Math.floor(rand() * list.length)];
const between = (rand, lo, hi) => lo + Math.floor(rand() * (hi - lo + 1));

/** Addresses come from the documentation ranges (RFC 5737): no real host is involved. */
export const ATTACKER = {ssh: '203.0.113.45', scan: '198.51.100.7', web: '198.51.100.66', dns: '192.0.2.77'};

/**
 * Lines with growing time stamps from a list of events [gapSeconds, builder(timeText)].
 *
 * @param {Array} events
 * @param {number} startSeconds seconds after midnight
 * @param {Function} format builds the time text from h, m, s
 * @returns {string[]}
 */
const timed = (events, startSeconds, format) => {
    let t = startSeconds;
    return events.map(([gap, build]) => {
        t += gap;
        return build(format(Math.floor(t / 3600) % 24, Math.floor(t / 60) % 60, t % 60));
    });
};

let cache = {};

/**
 * Shuffle attack events into the normal events while keeping the order inside each group.
 *
 * @param {Array} normal
 * @param {Array} attack
 * @param {Function} rand
 * @returns {Array}
 */
const interleave = (normal, attack, rand) => {
    const out = [];
    let [i, j] = [0, 0];
    while (i < normal.length || j < attack.length) {
        const takeAttack = j < attack.length && (i >= normal.length || rand() < 0.55);
        out.push(takeAttack ? attack[j++] : normal[i++]);
    }
    return out;
};

/**
 * An sshd auth.log: normal logins and an SSH brute force that finally gets in as root.
 *
 * @returns {string}
 */
export const sshLog = () => {
    if (cache.ssh) {
        return cache.ssh;
    }
    const rand = rng(11);
    const fmt = (h, m, s) => `Nov 14 ${pad(h)}:${pad(m)}:${pad(s)}`;
    const host = 'srv01 sshd';
    const normal = [];
    for (let i = 0; i < 8; i++) {
        const ip = `192.0.2.${between(rand, 10, 40)}`;
        const pid = between(rand, 2000, 9000);
        normal.push([between(rand, 20, 200), (ts) =>
            `${ts} ${host}[${pid}]: Accepted publickey for alice from ${ip} port ${between(rand, 40000, 60000)} ssh2`]);
    }
    normal.push([60, (ts) => `${ts} ${host}[4410]: Failed password for alice from 192.0.2.12 port 51514 ssh2`]);
    normal.push([30, (ts) => `${ts} ${host}[4411]: Accepted password for alice from 192.0.2.12 port 51516 ssh2`]);
    const users = ['admin', 'root', 'test', 'oracle', 'ubuntu', 'pi', 'postgres', 'guest', 'ftp', 'user'];
    const attack = [];
    for (let i = 0; i < 34; i++) {
        const name = users[i % users.length];
        const invalid = name === 'root' ? '' : 'invalid user ';
        const pid = 5000 + i;
        attack.push([between(rand, 1, 4), (ts) =>
            `${ts} ${host}[${pid}]: Failed password for ${invalid}${name} from ${ATTACKER.ssh} ` +
            `port ${between(rand, 30000, 65000)} ssh2`]);
    }
    attack.push([2, (ts) => `${ts} ${host}[5100]: Accepted password for root from ${ATTACKER.ssh} port 41022 ssh2`]);
    attack.push([1, (ts) => `${ts} ${host}[5100]: pam_unix(sshd:session): session opened for user root by (uid=0)`]);
    cache.ssh = timed(interleave(normal, attack, rand), 2 * 3600 + 55 * 60, fmt).join('\n');
    return cache.ssh;
};

/**
 * A firewall log: normal traffic and a port scan from one address.
 *
 * @returns {string}
 */
export const firewallLog = () => {
    if (cache.fw) {
        return cache.fw;
    }
    const rand = rng(23);
    const fmt = (h, m, s) => `Nov 14 ${pad(h)}:${pad(m)}:${pad(s)}`;
    const line = (ts, action, src, port, proto = 'TCP') =>
        `${ts} fw01 kernel: [FW ${action}] IN=eth0 SRC=${src} DST=192.0.2.5 PROTO=${proto} ` +
        `SPT=${between(rand, 1024, 65000)} DPT=${port}`;
    const normal = [];
    for (let i = 0; i < 30; i++) {
        const src = `192.0.2.${between(rand, 50, 120)}`;
        const port = pick(rand, [80, 443, 443, 443, 53, 22]);
        normal.push([between(rand, 2, 20), (ts) => line(ts, 'ACCEPT', src, port, port === 53 ? 'UDP' : 'TCP')]);
    }
    const scan = [];
    for (let port = 20; port <= 90; port += 1) {
        scan.push([1, (ts) => line(ts, 'DROP', ATTACKER.scan, port)]);
    }
    [443, 3306, 3389, 8080].forEach((port) => scan.push([1, (ts) => line(ts, 'DROP', ATTACKER.scan, port)]));
    cache.fw = timed(interleave(normal, scan, rand), 10 * 3600 + 20 * 60, fmt).join('\n');
    return cache.fw;
};

/**
 * A web server access.log: visitors and an attacker probing for SQL injection and path traversal.
 *
 * @returns {string}
 */
export const accessLog = () => {
    if (cache.web) {
        return cache.web;
    }
    const rand = rng(37);
    const fmt = (h, m, s) => `${pad(h)}:${pad(m)}:${pad(s)}`;
    const entry = (ts, ip, request, status, size, agent) =>
        `${ip} - - [14/Nov/2026:${ts} +0000] "${request} HTTP/1.1" ${status} ${size} "-" "${agent}"`;
    const browsers = ['Mozilla/5.0 (Windows NT 10.0)', 'Mozilla/5.0 (X11; Linux x86_64)', 'Mozilla/5.0 (iPhone; CPU iPhone OS 17)'];
    const pages = ['GET /', 'GET /courses', 'GET /login', 'GET /css/site.css', 'GET /img/logo.png', 'POST /login', 'GET /contact'];
    const normal = [];
    for (let i = 0; i < 40; i++) {
        const ip = `192.0.2.${between(rand, 130, 200)}`;
        const [request, agent] = [pick(rand, pages), pick(rand, browsers)];
        normal.push([between(rand, 3, 25), (ts) =>
            entry(ts, ip, request, pick(rand, [200, 200, 200, 304]), between(rand, 300, 9000), agent)]);
    }
    const sqlmap = 'sqlmap/1.7';
    const probes = [
        ['GET /products?id=1', 200], ["GET /products?id=1'", 500], ["GET /products?id=1' OR '1'='1", 200],
        ["GET /products?id=1' UNION SELECT name,password FROM users--", 200], ['GET /admin', 403], ['GET /wp-login.php', 404],
        ['GET /.env', 404], ['GET /../../etc/passwd', 400], ['GET /products?id=1;DROP TABLE users', 500], ['GET /phpmyadmin/', 404],
    ];
    const attack = probes.map(([request, status]) => [between(rand, 1, 3), (ts) =>
        entry(ts, ATTACKER.web, request, status, between(rand, 200, 4000), sqlmap)]);
    cache.web = timed(interleave(normal, attack, rand), 10 * 3600, fmt).join('\n');
    return cache.web;
};

/**
 * A DNS query log: normal lookups and one host that sends long encoded names to one domain (DNS tunnelling).
 *
 * @returns {string}
 */
export const dnsLog = () => {
    if (cache.dns) {
        return cache.dns;
    }
    const rand = rng(41);
    const fmt = (h, m, s) => `14-Nov-2026 ${pad(h)}:${pad(m)}:${pad(s)}`;
    const domains = ['www.example.org', 'moodle.example.org', 'cdn.example.net', 'mail.example.org', 'update.example.com'];
    const hex = (n) => Array.from({length: n}, () => '0123456789abcdef'[Math.floor(rand() * 16)]).join('');
    const normal = [];
    for (let i = 0; i < 40; i++) {
        const client = `192.0.2.${between(rand, 20, 70)}`;
        const domain = pick(rand, domains);
        normal.push([between(rand, 2, 15), (ts) => `${ts} client ${client}#${between(rand, 30000, 60000)}: query: ${domain} IN A`]);
    }
    const tunnel = [];
    for (let i = 0; i < 30; i++) {
        tunnel.push([between(rand, 1, 3), (ts) =>
            `${ts} client ${ATTACKER.dns}#${between(rand, 30000, 60000)}: query: ${hex(48)}.t.evil-cdn.example IN TXT`]);
    }
    cache.dns = timed(interleave(normal, tunnel, rand), 9 * 3600 + 30 * 60, fmt).join('\n');
    return cache.dns;
};

/** The logs by id. */
export const LOGS = {ssh: sshLog, firewall: firewallLog, access: accessLog, dns: dnsLog};

/**
 * Lines that match a search: a regular expression (case-insensitive) or, when that is not valid, plain text.
 *
 * @param {string} text
 * @param {string} query
 * @returns {string[]}
 */
export const filterLines = (text, query) => {
    const lines = text.split('\n');
    if (query === '') {
        return lines;
    }
    let test;
    try {
        const rx = new RegExp(query, 'i');
        test = (l) => rx.test(l);
    } catch (e) {
        const needle = query.toLowerCase();
        test = (l) => l.toLowerCase().includes(needle);
    }
    return lines.filter(test);
};

/**
 * The most frequent IPv4 addresses (or dns names of the form x.y.z) in lines.
 *
 * @param {string[]} lines
 * @param {number} limit
 * @returns {[string, number][]}
 */
export const topAddresses = (lines, limit = 5) => {
    const counts = new Map();
    lines.forEach((line) => {
        const ip = /\b(?:\d{1,3}\.){3}\d{1,3}\b/.exec(line);
        if (ip) {
            counts.set(ip[0], (counts.get(ip[0]) || 0) + 1);
        }
    });
    return Array.from(counts).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, limit);
};

/**
 * Read HTTP response headers into a lower-case map.
 *
 * @param {string} text
 * @returns {Object}
 */
const readHeaders = (text) => {
    const headers = {};
    String(text).split('\n').forEach((line) => {
        const i = line.indexOf(':');
        if (i > 0) {
            headers[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim();
        }
    });
    return headers;
};

/**
 * Judge the security headers of a response.
 *
 * @param {string} text headers, one per line
 * @returns {{id: string, ok: boolean}[]}
 */
export const analyzeHeaders = (text) => {
    const h = readHeaders(text);
    const hsts = /max-age=(\d+)/.exec(h['strict-transport-security'] || '');
    const csp = h['content-security-policy'] || '';
    return [
        {id: 'hsts', ok: !!hsts && Number(hsts[1]) >= 15552000},
        {id: 'csp', ok: csp !== '' && !/unsafe-inline|\*/.test(csp)},
        {id: 'frame', ok: /^(deny|sameorigin)$/i.test(h['x-frame-options'] || '') || /frame-ancestors/.test(csp)},
        {id: 'nosniff', ok: (h['x-content-type-options'] || '').toLowerCase() === 'nosniff'},
        {id: 'referrer', ok: (h['referrer-policy'] || '') !== ''},
        {id: 'server', ok: !/\d/.test(h.server || '') && !h['x-powered-by']},
    ];
};

const isUtf8Text = (bytes) => {
    try {
        const text = new TextDecoder('utf-8', {fatal: true}).decode(bytes);
        // Tab, line breaks, printable ASCII and anything above: no other control characters.
        return /^[\x09\x0a\x0d\x20-\x7e\u00a0-\uffff]*$/.test(text) ? text : null; // eslint-disable-line no-control-regex
    } catch (e) {
        return null;
    }
};

/**
 * Decode text with one encoding.
 *
 * @param {string} input
 * @param {string} kind base64, hex or url
 * @returns {string|null} null when the input does not fit the encoding
 */
export const decodeAs = (input, kind) => {
    const text = String(input).trim();
    try {
        if (kind === 'url') {
            return /%[0-9a-fA-F]{2}/.test(text) ? decodeURIComponent(text.replace(/\+/g, ' ')) : null;
        }
        if (kind === 'hex') {
            const hex = text.replace(/^0x/i, '').replace(/[\s:]/g, '');
            if (!/^(?:[0-9a-fA-F]{2})+$/.test(hex)) {
                return null;
            }
            return isUtf8Text(Uint8Array.from(hex.match(/../g), (b) => parseInt(b, 16)));
        }
        if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(text) || text.length % 4 === 1) {
            return null;
        }
        const standard = text.replace(/-/g, '+').replace(/_/g, '/');
        const binary = atob(standard + '='.repeat((4 - (standard.length % 4)) % 4));
        return isUtf8Text(Uint8Array.from(binary, (c) => c.charCodeAt(0)));
    } catch (e) {
        return null;
    }
};

/**
 * Peel encodings one after another until nothing decodes any more.
 *
 * @param {string} input
 * @returns {{layers: string[], text: string}}
 */
export const decodeAuto = (input) => {
    let text = String(input).trim();
    const layers = [];
    for (let i = 0; i < 6; i++) {
        const current = text;
        const next = ['url', 'hex', 'base64'].map((kind) => [kind, decodeAs(current, kind)])
            .find(([, out]) => out !== null && out !== current);
        if (!next) {
            break;
        }
        layers.push(next[0]);
        text = next[1];
    }
    return {layers, text};
};
