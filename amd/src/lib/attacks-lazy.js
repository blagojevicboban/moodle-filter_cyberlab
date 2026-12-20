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
 * Attacks on stored passwords (dictionary, rules, brute force) and the access control matrix, as pure functions.
 *
 * @module     filter_cyberlab/lib/attacks-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {md4, md5, sha256, utf16le, hmacMd5} from './hashes-lazy';
import {fromHex, hex} from './bytes-lazy';
import {bcryptDigest} from './bcrypt-lazy';
import {COMMON_PASSWORDS} from './password-lazy';

/** Most hashes one run computes: the browser has to stay responsive. */
export const MAX_HASHES = 1500000;

/** Bcrypt is deliberately slow: a run has to stay far below MAX_HASHES to keep the browser responsive. */
export const BCRYPT_COST = 4;
const BCRYPT_MAX_HASHES = 1000;

/**
 * Hash types of the exercise: how a password becomes a stored value, a rough guess rate of a graphics card, and the
 * most hashes one run may compute. bcrypt's hash keeps only the 31-character digest, to compare against the entries'
 * hash column; its case matters, unlike the hexadecimal digests of the other types.
 */
export const HASH_TYPES = {
    // The salt of NetNTLMv2 is the rest of the captured exchange: user|domain|server challenge|blob (hexadecimal).
    netntlmv2: {salted: true, rate: 6e9, hash: (password, salt) => {
        const [user, domain, challenge, blob] = salt.split('|');
        const key = hmacMd5(fromHex(md4(utf16le(password))), utf16le(user.toUpperCase() + domain));
        return hex(hmacMd5(key, Uint8Array.from([...fromHex(challenge), ...fromHex(blob)])));
    }},
    md5: {salted: false, rate: 1e10, hash: (password) => md5(new TextEncoder().encode(password))},
    ntlm: {salted: false, rate: 2e10, hash: (password) => md4(utf16le(password))},
    sha256salt: {salted: true, rate: 3e9, hash: (password, salt) => sha256(new TextEncoder().encode(salt + password))},
    bcrypt: {
        salted: true, caseSensitive: true, rate: 2e4, maxHashes: BCRYPT_MAX_HASHES,
        hash: (password, salt) => bcryptDigest(password, salt, BCRYPT_COST),
    },
};

/** The small word list of the exercise: common passwords and the words of a school. */
export const WORDLIST = [...COMMON_PASSWORDS, 'summer', 'winter', 'spring', 'autumn', 'school', 'student', 'teacher',
    'secret', 'hello', 'login', 'computer', 'internet', 'network', 'server', 'guitar', 'soccer', 'tiger', 'shadow',
    'flower', 'cookie', 'banana', 'orange', 'purple', 'silver', 'rocket', 'planet', 'matrix', 'ninja', 'pepper', 'cheese',
    'marko', 'ana', 'jovana', 'nikola', 'milica', 'stefan', 'petar', 'jelena', 'belgrade', 'novisad', 'partizan', 'zvezda'];

export const CHARSETS = {
    digits: '0123456789',
    lower: 'abcdefghijklmnopqrstuvwxyz',
    lowerdigits: 'abcdefghijklmnopqrstuvwxyz0123456789',
};

const LEET = {a: '4', e: '3', i: '1', o: '0', s: '5'};

/**
 * Parse the stored values: one per line, user:hash, or user:salt:hash for a salted type.
 *
 * @param {string} text
 * @param {boolean} salted
 * @param {boolean} caseSensitive keep the hash's case instead of folding it to lower case (bcrypt)
 * @returns {{user: string, salt: string, hash: string}[]|null} null when a line is wrong
 */
export const parseEntries = (text, salted, caseSensitive = false) => {
    const entries = [];
    for (const line of String(text).split(/\r?\n/).map((l) => l.trim()).filter((l) => l !== '')) {
        const parts = line.split(':');
        if (parts.length !== (salted ? 3 : 2) || parts.some((p) => p === '')) {
            return null;
        }
        const hash = parts[parts.length - 1];
        entries.push({user: parts[0], salt: salted ? parts[1] : '', hash: caseSensitive ? hash : hash.toLowerCase()});
    }
    return entries.length > 0 ? entries : null;
};

/**
 * Parse a Responder capture, one per line in the form John the Ripper reads:
 * user::DOMAIN:server challenge:NTProofStr:blob (hexadecimal).
 *
 * @param {string} text
 * @returns {{user: string, salt: string, hash: string}[]|null} null when a line is wrong
 */
export const parseCaptures = (text) => {
    const entries = [];
    for (const line of String(text).split(/\r?\n/).map((l) => l.trim()).filter((l) => l !== '')) {
        const [user, empty, domain, challenge, proof, blob, ...rest] = line.split(':');
        const isHex = (h, n) => /^[0-9a-fA-F]+$/.test(h || '') && h.length % 2 === 0 && (n === 0 || h.length === n);
        if (rest.length || empty !== '' || !user || !domain || !isHex(challenge, 16) || !isHex(proof, 32) || !isHex(blob, 0)) {
            return null;
        }
        entries.push({user, salt: [user, domain, challenge, blob].join('|'), hash: proof.toLowerCase()});
    }
    return entries.length > 0 ? entries : null;
};

/**
 * Build the line of a capture for a password, as Responder would log it.
 *
 * @param {string} user
 * @param {string} domain
 * @param {string} password
 * @param {string} challenge 16 hexadecimal digits
 * @param {string} blob hexadecimal
 * @returns {string}
 */
export const captureLine = (user, domain, password, challenge, blob) =>
    `${user}::${domain}:${challenge}:${HASH_TYPES.netntlmv2.hash(password, [user, domain, challenge, blob].join('|'))}:${blob}`;

/**
 * The variants of a word the rules produce, without the word itself.
 *
 * @param {string} word
 * @param {{cap: boolean, digits: boolean, leet: boolean, bang: boolean}} rules
 * @returns {string[]}
 */
export const variants = (word, rules) => {
    let bases = [word];
    if (rules.cap) {
        bases.push(word.charAt(0).toUpperCase() + word.slice(1));
    }
    if (rules.leet) {
        bases = bases.concat(bases.map((b) => b.replace(/[aeios]/gi, (c) => LEET[c.toLowerCase()])));
    }
    let out = bases.slice();
    if (rules.digits) {
        const tails = [];
        for (let n = 0; n < 100; n++) {
            tails.push(String(n));
        }
        for (let y = 1990; y <= 2030; y++) {
            tails.push(String(y));
        }
        out = out.concat(...bases.map((b) => tails.map((t) => b + t)));
    }
    if (rules.bang) {
        out = out.concat(out.map((o) => o + '!'));
    }
    return Array.from(new Set(out)).filter((o) => o !== word);
};

/**
 * Candidates of a brute force search, shortest first.
 *
 * @param {string} charset
 * @param {number} maxLength
 * @returns {Generator<string>}
 */
export function* bruteForce(charset, maxLength) {
    for (let length = 1; length <= maxLength; length++) {
        const index = new Array(length).fill(0);
        for (;;) {
            yield index.map((i) => charset[i]).join('');
            let at = length - 1;
            while (at >= 0 && ++index[at] === charset.length) {
                index[at--] = 0;
            }
            if (at < 0) {
                break;
            }
        }
    }
}

/**
 * Attack stored passwords. An unsalted hash is computed once for every candidate and compared with all users at once;
 * a salted one has to be computed again for every user, which is what the salt is for.
 *
 * @param {Object} job
 * @param {string} job.type key of HASH_TYPES
 * @param {{user: string, salt: string, hash: string}[]} job.entries
 * @param {boolean} job.dictionary try the word list
 * @param {Object} job.rules rules of variants, see variants()
 * @param {string} job.charset characters of the brute force, empty for none
 * @param {number} job.maxLength longest brute force candidate
 * @returns {{found: Object[], hashes: number, truncated: boolean, left: string[]}}
 */
export const crack = (job) => {
    const type = HASH_TYPES[job.type];
    const maxHashes = type.maxHashes || MAX_HASHES;
    const open = new Map(job.entries.map((e) => [e.user, e]));
    const found = [];
    let hashes = 0;
    let truncated = false;
    const byHash = new Map();
    if (!type.salted) {
        job.entries.forEach((e) => byHash.set(e.hash, (byHash.get(e.hash) || []).concat(e.user)));
    }
    const phases = [];
    if (job.dictionary) {
        phases.push(['dictionary', WORDLIST]);
        const anyRule = Object.values(job.rules).some(Boolean);
        if (anyRule) {
            phases.push(['rules', (function* () {
                for (const word of WORDLIST) {
                    yield* variants(word, job.rules);
                }
            })()]);
        }
    }
    if (job.charset) {
        phases.push(['brute', bruteForce(job.charset, job.maxLength)]);
    }
    const attempt = (candidate, how) => {
        if (type.salted) {
            for (const entry of Array.from(open.values())) {
                hashes++;
                if (type.hash(candidate, entry.salt) === entry.hash) {
                    found.push({user: entry.user, password: candidate, how, hashes});
                    open.delete(entry.user);
                }
            }
            return;
        }
        hashes++;
        for (const user of byHash.get(type.hash(candidate)) || []) {
            if (open.has(user)) {
                found.push({user, password: candidate, how, hashes});
                open.delete(user);
            }
        }
    };
    for (const [how, candidates] of phases) {
        for (const candidate of candidates) {
            if (open.size === 0) {
                break;
            }
            if (hashes >= maxHashes) {
                truncated = true;
                break;
            }
            attempt(candidate, how);
        }
    }
    return {found, hashes, truncated, left: Array.from(open.keys())};
};

/** Rights of the access matrix, from none to the most. */
export const RIGHTS = ['-', 'r', 'm', 'f'];

/** Users and resources of the school information system, and the rights each job needs (least privilege). */
export const ACCESS = {
    users: ['teacher', 'student', 'secretary', 'admin', 'guest'],
    resources: ['grades', 'exams', 'site', 'backup', 'mail'],
    needed: {
        teacher: {grades: 'm', exams: 'm', site: 'r', backup: '-', mail: 'm'},
        student: {grades: '-', exams: '-', site: 'r', backup: '-', mail: 'm'},
        secretary: {grades: 'r', exams: '-', site: 'm', backup: '-', mail: 'm'},
        admin: {grades: '-', exams: '-', site: 'f', backup: 'f', mail: 'f'},
        guest: {grades: '-', exams: '-', site: 'r', backup: '-', mail: '-'},
    },
};

/**
 * Parse a matrix, one line per user: "teacher: grades=m, exams=m". Missing cells mean no right.
 *
 * @param {string} text
 * @returns {{matrix: Object, error: (string|null)}} error is the first wrong token
 */
export const parseMatrix = (text) => {
    const matrix = {};
    ACCESS.users.forEach((u) => {
        matrix[u] = Object.fromEntries(ACCESS.resources.map((r) => [r, '-']));
    });
    for (const line of String(text).split(/\r?\n/).map((l) => l.trim()).filter((l) => l !== '')) {
        const [user, rest] = line.split(':');
        if (!ACCESS.users.includes(user.trim()) || rest === undefined) {
            return {matrix, error: user.trim()};
        }
        for (const cell of rest.split(',').map((c) => c.trim()).filter((c) => c !== '')) {
            const [resource, right] = cell.split('=').map((x) => x.trim());
            if (!ACCESS.resources.includes(resource) || !RIGHTS.includes(right)) {
                return {matrix, error: cell};
            }
            matrix[user.trim()][resource] = right;
        }
    }
    return {matrix, error: null};
};

/**
 * Compare a matrix with the rights the jobs need.
 *
 * @param {Object} matrix
 * @returns {{excess: string[], missing: string[]}} cells as "user resource"
 */
export const compareMatrix = (matrix) => {
    const excess = [];
    const missing = [];
    for (const user of ACCESS.users) {
        for (const resource of ACCESS.resources) {
            const [have, need] = [RIGHTS.indexOf(matrix[user][resource]), RIGHTS.indexOf(ACCESS.needed[user][resource])];
            if (have > need) {
                excess.push(`${user} ${resource}: ${matrix[user][resource]} > ${ACCESS.needed[user][resource]}`);
            } else if (have < need) {
                missing.push(`${user} ${resource}: ${matrix[user][resource]} < ${ACCESS.needed[user][resource]}`);
            }
        }
    }
    return {excess, missing};
};

/**
 * The matrix by resource (an access control list) and by user (a list of capabilities).
 *
 * @param {Object} matrix
 * @returns {{acl: string, capabilities: string}}
 */
export const views = (matrix) => ({
    acl: ACCESS.resources.map((r) => `${r}: ` + (ACCESS.users.filter((u) => matrix[u][r] !== '-')
        .map((u) => `${u}=${matrix[u][r]}`).join(', ') || '-')).join('\n'),
    capabilities: ACCESS.users.map((u) => `${u}: ` + (ACCESS.resources.filter((r) => matrix[u][r] !== '-')
        .map((r) => `${r}=${matrix[u][r]}`).join(', ') || '-')).join('\n'),
});

/** Second factors and the attacks of the AAA exercise. */
export const MFA_METHODS = ['none', 'sms', 'totp', 'push', 'pushnum', 'fido'];
export const MFA_ATTACKS = ['phish', 'simswap', 'fatigue', 'malware'];

/** Which attacks each method withstands (true), in the order of MFA_ATTACKS. */
const MFA_RESISTS = {
    none: [false, false, false, false],
    sms: [false, false, true, false],
    totp: [false, true, true, false],
    push: [false, true, false, false],
    pushnum: [false, true, true, false],
    fido: [true, true, true, true],
};

/**
 * How a second factor stands against each attack.
 *
 * @param {string} method key of MFA_METHODS
 * @returns {{attack: string, resists: boolean}[]|null} null for an unknown method
 */
export const mfaVerdicts = (method) => (MFA_RESISTS[method] ?
    MFA_ATTACKS.map((attack, i) => ({attack, resists: MFA_RESISTS[method][i]})) : null);
