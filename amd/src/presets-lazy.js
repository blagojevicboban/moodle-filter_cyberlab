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
 * Ready exercises of phase 1. Their texts live in the language files as preset_<id>_title, _task and _hint1...
 *
 * @module     filter_cyberlab/presets-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {caesar, vigenere} from './lib/classic-lazy';
import {affine, otpLetters} from './lib/ciphers-lazy';
import {HASH_TYPES, captureLine} from './lib/attacks-lazy';

const FREQ_PLAIN = 'it was the best of times it was the worst of times it was the age of wisdom it was the age of foolishness ' +
    'it was the epoch of belief it was the epoch of incredulity';

const BREAK_PLAIN = 'the security of the school network does not depend on a secret method but on a secret key the attacker ' +
    'knows the method and reads every message on the network if the key is short and repeats along the text the same ' +
    'letters of the message are sometimes encrypted in the same way and the repeated groups show the length of the ' +
    'key after that every column of the text is only a shift cipher and the letter frequencies of the language give ' +
    'the key letter by letter so a short repeated key does not protect the message of the school';

const AFFINE_PLAIN = 'the meeting of the security club is in the computer room on the second floor after the last lesson';

/** Both messages of the exercise with a reused pad use this key. */
const REUSED_PAD = 'QMXKTRVBZLPWNHAGDYCEJFUSOIKQ';

/**
 * The stored values of the cracking exercises: user:hash or user:salt:hash, one per line.
 *
 * @param {string} type key of HASH_TYPES
 * @param {string[][]} rows [user, password, salt]
 * @returns {string}
 */
const stored = (type, rows) => rows.map(([user, password, salt]) => HASH_TYPES[type].salted ?
    `${user}:${salt}:${HASH_TYPES[type].hash(password, salt)}` : `${user}:${HASH_TYPES[type].hash(password)}`).join('\n');

const ALL_RIGHTS = ['teacher', 'student', 'secretary', 'admin', 'guest']
    .map((u) => `${u}: grades=f, exams=f, site=f, backup=f, mail=f`).join('\n');

/**
 * Preset exercises. params feed the tool of the module; hintCount is the number of hint strings.
 */
export const PRESETS = {
    'caesar-brute': {module: 'crypto_classic', mode: 'analyse', hintCount: 3, params: {
        tool: 'caesar', direction: 'decrypt', shift: 1, text: caesar('The treasure is hidden behind the old library', 9)}},
    'vigenere': {module: 'crypto_classic', mode: 'calculate', hintCount: 2, params: {
        tool: 'vigenere', direction: 'encrypt', key: 'LEMON', text: 'Attack at dawn'}},
    'frequency': {module: 'crypto_classic', mode: 'analyse', hintCount: 3, params: {
        tool: 'frequency', text: caesar(FREQ_PLAIN, 4)}},
    'playfair': {module: 'crypto_classic', mode: 'calculate', hintCount: 3, params: {
        tool: 'playfair', direction: 'encrypt', key: 'playfair example', text: 'Hide the gold in the tree stump'}},
    'hill': {module: 'crypto_classic', mode: 'calculate', hintCount: 3, params: {
        tool: 'hill', direction: 'encrypt', key: 'HILL', text: 'short example'}},
    'columnar': {module: 'crypto_classic', mode: 'calculate', hintCount: 3, params: {
        tool: 'columnar', direction: 'encrypt', key: 'ZEBRAS', text: 'We are discovered, flee at once'}},
    'double-columnar': {module: 'crypto_classic', mode: 'calculate', hintCount: 2, params: {
        tool: 'double_columnar', direction: 'encrypt', key: 'ZEBRAS', key2: 'STRIPE', text: 'We are discovered, flee at once'}},
    'otp-reuse': {module: 'crypto_classic', mode: 'analyse', hintCount: 3, params: {
        tool: 'otp_reuse', c1: otpLetters('The exam is moved to Friday', REUSED_PAD).text,
        c2: otpLetters('Send the answers before noon', REUSED_PAD).text, crib: ''}},
    'vigenere-break': {module: 'crypto_classic', mode: 'analyse', hintCount: 3, params: {
        tool: 'vigenere_break', language: 'en', length: 1, key: '', text: vigenere(BREAK_PLAIN, 'CIPHER')}},
    'affine-brute': {module: 'crypto_classic', mode: 'analyse', hintCount: 2, params: {
        tool: 'affine', direction: 'decrypt', a: 1, b: 0, language: 'en', text: affine(AFFINE_PLAIN, 7, 3)}},
    'aes-round': {module: 'crypto_modern', mode: 'analyse', hintCount: 3, params: {
        tool: 'aes_round', block: '3243f6a8885a308d313198a2e0370734', key: '2b7e151628aed2a6abf7158809cf4f3c', round: 1}},
    'aes-modes': {module: 'crypto_modern', mode: 'analyse', hintCount: 3, params: {
        tool: 'aes_modes', text: 'SAME BLOCK 1234!SAME BLOCK 1234!SAME BLOCK 1234!', key: 'school-key', size: '128', mode: 'ecb',
        iv: '000102030405060708090a0b0c0d0e0f'}},
    'aes-penguin': {module: 'crypto_modern', mode: 'analyse', hintCount: 2, params: {
        tool: 'aes_penguin', key: 'school-key', mode: 'ecb'}},
    'rc4': {module: 'crypto_modern', mode: 'analyse', hintCount: 2, params: {tool: 'rc4', key: 'Key', text: 'Plaintext'}},
    'stream-reuse': {module: 'crypto_modern', mode: 'analyse', hintCount: 3, params: {
        tool: 'stream_reuse', key: 'pad2024', first: 'Meet me at the library at noon', second: 'Bring the exam answers to me today',
        crib: ''}},
    'modmath': {module: 'crypto_modern', mode: 'calculate', hintCount: 2, params: {tool: 'modmath', a: 5, b: 117, n: 19}},
    'ulam': {module: 'crypto_modern', mode: 'analyse', hintCount: 2, params: {tool: 'ulam', size: 101, start: 1}},
    'dh-mitm': {module: 'crypto_modern', mode: 'attack_and_fix', hintCount: 3, params: {
        tool: 'dh_mitm', p: 467, g: 2, a: 12, b: 29, ma: 35, mb: 51, attack: true, signed: false}},
    'hash-compare': {module: 'crypto_modern', mode: 'analyse', hintCount: 2, params: {tool: 'hashes', text: 'Pay Alice 10 euros'}},
    'file-check': {module: 'crypto_modern', mode: 'analyse', hintCount: 3, params: {tool: 'file_check', source: 'tampered'}},
    'ec-points': {module: 'crypto_modern', mode: 'calculate', hintCount: 2, params: {
        tool: 'ec_points', p: 97, a: 1, b: 4, G: '0, 2', Q: '54, 24', k: 5}},
    'ecdh': {module: 'crypto_modern', mode: 'calculate', hintCount: 2, params: {
        tool: 'ecdh', p: 97, a: 1, b: 4, G: '0, 2', da: 17, db: 31}},
    'ecdsa': {module: 'crypto_modern', mode: 'analyse', hintCount: 2, params: {
        tool: 'ecdsa', p: 97, a: 1, b: 4, G: '0, 2', d: 17, k: 23, message: 'Grade: 5', received: 'Grade: 5'}},
    'base64': {module: 'crypto_modern', mode: 'calculate', hintCount: 2, params: {
        tool: 'base64', direction: 'encode', text: 'Zdravo, sveta!'}},
    'avalanche': {module: 'crypto_modern', mode: 'analyse', hintCount: 2, params: {
        tool: 'avalanche', a: 'Pay Alice 10 euros', b: 'Pay Alice 11 euros'}},
    'hmac': {module: 'crypto_modern', mode: 'analyse', hintCount: 2, params: {
        tool: 'hmac', key: 'school-secret', message: 'Transfer 100 euros to account 12345',
        received: 'Transfer 900 euros to account 12345'}},
    'dh': {module: 'crypto_modern', mode: 'calculate', hintCount: 3, params: {tool: 'dh', p: 23, g: 5, a: 6, b: 15}},
    'rsa': {module: 'crypto_modern', mode: 'calculate', hintCount: 3, params: {tool: 'rsa', p: 11, q: 13, e: 7, m: 9}},
    'signature': {module: 'crypto_modern', mode: 'analyse', hintCount: 2, params: {
        tool: 'signature', p: 61, q: 53, e: 17, message: 'Grade: 5', received: 'Grade: 5'}},
    'password-entropy': {module: 'password_lab', mode: 'analyse', hintCount: 3, params: {tool: 'entropy', password: 'Summer2024'}},
    'sqli-login': {module: 'appsec_sqli', mode: 'attack_and_fix', hintCount: 3, params: {
        tool: 'login', username: 'alice', password: 'wrong'}},
    'sqli-union': {module: 'appsec_sqli', mode: 'attack_and_fix', hintCount: 3, params: {tool: 'union', term: 'note'}},
    'xss-reflected': {module: 'appsec_xss', mode: 'attack_and_fix', hintCount: 3, params: {tool: 'reflected', q: 'notebook'}},
    'xss-stored': {module: 'appsec_xss', mode: 'attack_and_fix', hintCount: 3, params: {tool: 'stored', comment: 'Thanks!'}},
    'idor': {module: 'appsec_idor', mode: 'attack_and_fix', hintCount: 3, params: {user: 'alice', id: 101}},
    'jwt': {module: 'appsec_jwt', mode: 'attack_and_fix', hintCount: 3, params: {signing: 'empty'}},
    'cookies': {module: 'appsec_cookies', mode: 'attack_and_fix', hintCount: 2, params: {}},
    'ssh-bruteforce': {module: 'forensics_logs', mode: 'analyse', hintCount: 3, params: {tool: 'logs', log: 'ssh', filter: ''}},
    'port-scan': {module: 'forensics_logs', mode: 'analyse', hintCount: 3, params: {tool: 'logs', log: 'firewall', filter: ''}},
    'access-log': {module: 'forensics_logs', mode: 'analyse', hintCount: 3, params: {tool: 'logs', log: 'access', filter: ''}},
    'dns-traffic': {module: 'forensics_logs', mode: 'analyse', hintCount: 3, params: {tool: 'logs', log: 'dns', filter: ''}},
    'security-headers': {module: 'forensics_headers', mode: 'attack_and_fix', hintCount: 3, params: {}},
    'decode-payload': {module: 'forensics_logs', mode: 'analyse', hintCount: 3, params: {
        tool: 'decode', input: 'JTJFJTJFJTJGJTJFJTJFJTJGZXRjJTJGcGFzc3dk'}},
    'phishing-email': {module: 'phishing_lab', mode: 'analyse', hintCount: 3, params: {tool: 'email'}},
    'spf-dkim-dmarc': {module: 'phishing_lab', mode: 'analyse', hintCount: 3, params: {tool: 'auth'}},
    'fake-wifi-cert': {module: 'phishing_lab', mode: 'analyse', hintCount: 3, params: {tool: 'cert'}},
    'totp': {module: 'phishing_lab', mode: 'calculate', hintCount: 3, params: {tool: 'totp'}},
    'salt-rainbow': {module: 'password_lab', mode: 'analyse', hintCount: 3, params: {tool: 'rainbow', password: 'dragon'}},
    'crack-md5': {module: 'password_lab', mode: 'analyse', hintCount: 3, params: {tool: 'crack', type: 'md5', dictionary: true,
        hashes: stored('md5', [['alice', 'dragon'], ['bob', 'Summer24'], ['carol', '4821'], ['dave', 'Tiger2019!'],
            ['erin', 'xQ7!mZ#v2']])}},
    'crack-ntlm': {module: 'password_lab', mode: 'analyse', hintCount: 3, params: {tool: 'crack', type: 'ntlm', dictionary: true,
        hashes: stored('ntlm', [['Administrator', 'Welcome1'], ['jsmith', 'p455w0rd'], ['helpdesk', 'qwerty'],
            ['svc_backup', 'Zk8#nQ4vL1']])}},
    'crack-salted': {module: 'password_lab', mode: 'analyse', hintCount: 3, params: {tool: 'crack', type: 'sha256salt',
        dictionary: true, hashes: stored('sha256salt', [['alice', 'dragon', 'k9Zq'], ['bob', 'dragon', 'p2Xe'],
            ['carol', 'monkey', 'm7Lw']])}},
    'crack-bcrypt': {module: 'password_lab', mode: 'analyse', hintCount: 3, params: {tool: 'crack', type: 'bcrypt',
        dictionary: true, hashes: stored('bcrypt', [['alice', 'dragon', 'Qf3kLpXz9mNc1VrS0TbhWe'],
            ['bob', 'dragon', 'Hn8dYtAo2sKqUe6CfZxjLm'], ['carol', 'xQ7!mZ#v2', 'Rk1oPwVn4tGhC9sLbYdXzE']])}},
    'responder-netntlmv2': {module: 'password_lab', mode: 'analyse', hintCount: 3, params: {tool: 'crack', type: 'netntlmv2',
        dictionary: true, hashes: [
            ['jmilic', 'Summer2024', '1a2b3c4d5e6f7081', '0101000000000000c0a8d9e2b4f1d701aa11bb22cc33dd440000000002000800'],
            ['pjovanovic', 'qwerty', '8877665544332211', '0101000000000000d8c2e4f0b4f1d701ff00ee11dd22cc330000000002000800'],
            ['svc_sql', 'Xw9#rT5!kQ2mLp', '0f1e2d3c4b5a6978', '0101000000000000e5f6a7b8b4f1d701123456789abcdef00000000002000800']]
            .map(([user, password, challenge, blob]) => captureLine(user, 'FIRMA', password, challenge, blob)).join('\n')}},
    'mfa-push': {module: 'password_lab', mode: 'analyse', hintCount: 3, params: {tool: 'mfa', method: 'push'}},
    'stego-lsb': {module: 'forensics_logs', mode: 'calculate', hintCount: 3, params: {tool: 'stego_embed'}},
    'stego-extract': {module: 'forensics_logs', mode: 'analyse', hintCount: 3, params: {tool: 'stego_extract'}},
    'stego-snow': {module: 'forensics_logs', mode: 'analyse', hintCount: 3, params: {tool: 'stego_snow'}},
    'access-matrix': {module: 'password_lab', mode: 'calculate', hintCount: 3, params: {tool: 'access', matrix: ALL_RIGHTS}},
    'x509-inspect': {module: 'crypto_modern', mode: 'analyse', hintCount: 3, params: {
        tool: 'x509', sample: 'valid', host: 'portal.school.example'}},
    'x509-revoked': {module: 'crypto_modern', mode: 'analyse', hintCount: 3, params: {
        tool: 'x509', sample: 'revoked', host: 'portal.school.example'}},
    'gpg-pair': {module: 'crypto_modern', mode: 'calculate', hintCount: 2, params: {tool: 'gpg', action: 'sign'}},
    'acme-flow': {module: 'crypto_modern', mode: 'calculate', hintCount: 2, params: {
        tool: 'acme', domain: 'portal.school.example'}},
    'wep-iv-reuse': {module: 'crypto_modern', mode: 'analyse', hintCount: 3, params: {tool: 'wep'}},
    'wpa2-handshake': {module: 'crypto_modern', mode: 'analyse', hintCount: 3, params: {tool: 'wpa2'}},
    'tls-handshake': {module: 'crypto_modern', mode: 'analyse', hintCount: 3, params: {
        tool: 'tls', cert: 'fake', host: 'portal.school.example'}},
    'csrf': {module: 'forensics_logs', mode: 'attack_and_fix', hintCount: 3, params: {tool: 'csrf'}},
    'webserver-harden': {module: 'forensics_logs', mode: 'attack_and_fix', hintCount: 3, params: {tool: 'webserver'}},
    'privesc': {module: 'forensics_logs', mode: 'analyse', hintCount: 3, params: {tool: 'privesc'}},
    'malware-classify': {module: 'forensics_logs', mode: 'analyse', hintCount: 3, params: {tool: 'malware'}},
    'backup-321': {module: 'forensics_logs', mode: 'attack_and_fix', hintCount: 3, params: {tool: 'backup'}},
    'oauth-pkce': {module: 'forensics_logs', mode: 'attack_and_fix', hintCount: 3, params: {tool: 'oauth'}},
    'attack-phases': {module: 'forensics_logs', mode: 'analyse', hintCount: 2, params: {tool: 'attack_phases'}},
    'cert-report': {module: 'forensics_logs', mode: 'analyse', hintCount: 2, params: {tool: 'cert_report'}},
};

/**
 * Ordered list of presets following the 2024 curriculum "Information System Security IV" (Zaštita IS IV).
 */
export const CURRICULUM_ZIS4 = [
    'attack-phases', 'cert-report',
    'stego-lsb', 'stego-extract', 'stego-snow',
    'caesar-brute', 'playfair', 'columnar', 'double-columnar', 'vigenere-break',
    'aes-round', 'aes-modes', 'aes-penguin', 'modmath', 'rsa', 'dh', 'dh-mitm', 'hash-compare', 'ecdsa',
    'x509-inspect', 'x509-revoked', 'gpg-pair', 'acme-flow',
    'password-entropy', 'crack-md5', 'crack-ntlm', 'responder-netntlmv2', 'access-matrix', 'mfa-push',
    'port-scan', 'wep-iv-reuse', 'wpa2-handshake', 'tls-handshake',
    'malware-classify', 'phishing-email', 'backup-321', 'privesc',
    'sqli-login', 'xss-reflected', 'csrf', 'webserver-harden', 'oauth-pkce',
];

/**
 * Expand a scenario that names a preset: the preset supplies module, mode and params, the scenario may override them.
 *
 * @param {Object} config valid cyberlab-v1 scenario
 * @returns {{config: Object, preset: (Object|null)}}
 */
export const expand = (config) => {
    const preset = config.preset ? PRESETS[config.preset] : null;
    if (!preset) {
        return {config, preset: null};
    }
    return {
        config: {...preset, ...config, params: {...preset.params, ...(config.params || {})}},
        preset,
    };
};
