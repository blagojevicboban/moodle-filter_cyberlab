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
 * Tests of the presets: every preset computes, shows what its task says, and has all its texts in the language files.
 *
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {PRESETS, expand} from '../../amd/src/presets-lazy.js';
import {validate} from '../../amd/src/schema-lazy.js';
import {describe as classic} from '../../amd/src/modules/crypto_classic-lazy.js';
import {describe as modern} from '../../amd/src/modules/crypto_modern-lazy.js';
import {describe as password} from '../../amd/src/modules/password_lab-lazy.js';
import {describe as sqli} from '../../amd/src/modules/appsec_sqli-lazy.js';
import {describe as xss} from '../../amd/src/modules/appsec_xss-lazy.js';
import {describe as jwt} from '../../amd/src/modules/appsec_jwt-lazy.js';
import {describe as idor} from '../../amd/src/modules/appsec_idor-lazy.js';
import {describe as cookies} from '../../amd/src/modules/appsec_cookies-lazy.js';
import {describe as logs} from '../../amd/src/modules/forensics_logs-lazy.js';
import {describe as headers} from '../../amd/src/modules/forensics_headers-lazy.js';
import {describe as phishing} from '../../amd/src/modules/phishing_lab-lazy.js';

const DESCRIBE = {
    crypto_classic: classic, crypto_modern: modern, password_lab: password, appsec_sqli: sqli, appsec_xss: xss, appsec_jwt: jwt,
    appsec_idor: idor, appsec_cookies: cookies, forensics_logs: logs, forensics_headers: headers,
    phishing_lab: phishing,
};

const readLang = (code) => {
    const text = readFileSync(new URL(`../../lang/${code}/filter_cyberlab.php`, import.meta.url), 'utf8');
    return new Map(Array.from(text.matchAll(/^\$string\['([^']+)'\] = '(.*)';$/gm), (m) => [m[1], m[2]]));
};
const LANG = {en: readLang('en'), sr_lt: readLang('sr_lt'), sr_cr: readLang('sr_cr')};

/** Default values of the fields of a descriptor, as the browser would read them. */
const defaults = (d) => Object.fromEntries(d.fields.map((f) => [f.name, f.value === undefined ? '' : (f.type === 'checkbox' ? f.value : String(f.value))]));

const tool = (id, override = {}) => {
    const {config} = expand({schema: 'cyberlab-v1', module: PRESETS[id].module, preset: id});
    const d = DESCRIBE[config.module](config.params);
    return {d, values: {...defaults(d), ...override}};
};
const run = async(id, override) => {
    const {d, values} = tool(id, override);
    return d.compute(values, (key) => key);
};

test('there are seventy-three presets and each one validates', () => {
    assert.equal(Object.keys(PRESETS).length, 73);
    for (const [id, p] of Object.entries(PRESETS)) {
        assert.deepEqual(validate({schema: 'cyberlab-v1', module: p.module, preset: id}), {ok: true, errors: []}, id);
    }
});

test('no tool names a field and an output the same: tool.js looks both up by data-region, so a clash corrupts the field', () => {
    for (const id of Object.keys(PRESETS)) {
        const {d} = tool(id);
        const fieldNames = new Set(d.fields.map((f) => f.name));
        const clashes = d.outputs.map((o) => o.name).filter((name) => fieldNames.has(name));
        assert.deepEqual(clashes, [], id);
    }
});

test('every text the presets and tools use exists in all three language files', () => {
    const needed = new Set();
    for (const [id, p] of Object.entries(PRESETS)) {
        const key = id.replace(/-/g, '_');
        needed.add(`preset_${key}_title`);
        needed.add(`preset_${key}_task`);
        for (let i = 1; i <= p.hintCount; i++) {
            needed.add(`preset_${key}_hint${i}`);
        }
        const {d} = tool(id);
        d.fields.forEach((f) => {
            needed.add(f.label);
            if (f.valueKey) {
                needed.add(f.valueKey);
            }
            (f.options || []).forEach((o) => needed.add(o.label));
        });
        d.outputs.forEach((o) => needed.add(o.label));
        (d.keys || []).forEach((k) => needed.add(k));
        if (d.chart) {
            needed.add('chart_text');
            needed.add('chart_english');
        }
    }
    for (const code of Object.keys(LANG)) {
        const missing = Array.from(needed).filter((k) => !LANG[code].has(k));
        assert.deepEqual(missing, [], code);
    }
});

test('the language files have the same keys', () => {
    const en = Array.from(LANG.en.keys()).sort();
    assert.deepEqual(Array.from(LANG.sr_lt.keys()).sort(), en);
    assert.deepEqual(Array.from(LANG.sr_cr.keys()).sort(), en);
});

test('the translations keep the placeholders of the English texts', () => {
    const marks = (text) => (text.match(/\{\$a(->\w+)?\}/g) || []).sort();
    for (const code of ['sr_lt', 'sr_cr']) {
        for (const [key, text] of LANG.en) {
            assert.deepEqual(marks(LANG[code].get(key)), marks(text), `${code} ${key}`);
        }
    }
});

test('no Cyrillic word has Latin letters in it', () => {
    for (const [key, text] of LANG.sr_cr) {
        const mixed = text.replace(/\\n/g, ' ').match(/[\u0400-\u04ff][a-z_]|[a-z_][\u0400-\u04ff]/i);
        assert.equal(mixed, null, `${key}: ${text}`);
    }
});

test('WEP refuses an initialisation vector that is not 24 bits', async() => {
    assert.equal((await run('wep-iv-reuse', {iv: '12'})).status.key, 'wep_bad_iv');
    assert.equal((await run('wep-iv-reuse', {crib: 'GET /'})).status.key, 'wep_crib_found');
});

test('Caesar brute force shows the plain text at shift 9', async() => {
    const r = await run('caesar-brute');
    assert.ok(r.outputs.brute.split('\n')[8].startsWith('9: The treasure is hidden'));
});

test('Vigenere encrypts the textbook example', async() => {
    assert.equal((await run('vigenere', {text: 'ATTACKATDAWN'})).outputs.result, 'LXFOPVEFRNHR');
});

test('frequency analysis finds shift 4', async() => {
    const r = await run('frequency');
    assert.deepEqual(r.status, {key: 'freq_shift', a: {top: 'I', shift: 4}, ok: true});
    assert.ok(r.outputs.guess.startsWith('it was the best of times'));
});

test('avalanche flips a large share of bits', async() => {
    const r = await run('avalanche');
    assert.equal(r.status.key, 'avalanche_result');
    assert.ok(r.status.a.bits > 90 && r.status.a.bits < 166);
});

test('HMAC detects the changed message and accepts the original', async() => {
    assert.equal((await run('hmac')).status.key, 'hmac_bad');
    assert.equal((await run('hmac', {received: 'Transfer 100 euros to account 12345'})).status.key, 'hmac_ok');
});

test('Diffie-Hellman gives the secret 2', async() => {
    const r = await run('dh');
    assert.deepEqual([r.outputs.pubA, r.outputs.pubB, r.outputs.sharedA, r.outputs.sharedB], ['8', '19', '2', '2']);
    assert.equal(r.status.key, 'dh_same');
    assert.equal((await run('dh', {p: '24'})).status.key, 'err_not_prime');
    assert.equal((await run('dh', {p: 'abc'})).status.key, 'err_numbers');
});

test('RSA with 11, 13, 7 and message 9', async() => {
    const r = await run('rsa');
    assert.deepEqual([r.outputs.n, r.outputs.phi, r.outputs.d, r.outputs.c, r.outputs.dec], ['143', '120', '103', '48', '9']);
    assert.equal((await run('rsa', {m: '200'})).status.key, 'rsa_err_m_range');
    assert.equal((await run('rsa', {e: '6'})).status.key, 'rsa_err_bad_exponent');
    assert.equal((await run('rsa', {q: '11'})).status.key, 'rsa_err_same_primes');
});

test('signature is valid for the original and fails for a changed message', async() => {
    assert.equal((await run('signature')).status.key, 'sig_valid');
    const bad = await run('signature', {received: 'Grade: 1'});
    assert.equal(bad.status.key, 'sig_invalid');
});

test('password entropy of Summer2024 and the common password warning', async() => {
    const r = await run('password-entropy');
    assert.equal(r.outputs.pool, '62');
    assert.equal(r.outputs.bits, (10 * Math.log2(62)).toFixed(1));
    assert.equal((await run('password-entropy', {password: 'dragon'})).status.key, 'pw_common');
    assert.equal((await run('password-entropy', {password: ''})).status.key, 'pw_empty');
});

test('rainbow table cracks dragon without a salt and fails with one', async() => {
    const plain = await run('salt-rainbow');
    assert.deepEqual(plain.status, {key: 'rainbow_found', a: 'dragon', ok: false});
    const salted = await run('salt-rainbow', {usesalt: true});
    assert.equal(salted.status.key, 'rainbow_notfound');
});

test('SQL login: the bypass works until the code uses a prepared statement', async() => {
    const fixed = 'db.query("SELECT * FROM users WHERE name = ? AND password = ?", [username, password]);';
    assert.equal((await run('sqli-login')).status, null);
    const hit = await run('sqli-login', {username: "admin' -- "});
    assert.equal(hit.status.key, 'sqli_exploited');
    assert.equal(hit.outputs.response, 'login_ok');
    assert.equal((await run('sqli-login', {username: "admin' -- ", code: fixed})).status.key, 'sqli_blocked');
    assert.equal((await run('sqli-login', {username: "admin'"})).status.key, 'sqli_error');
});

test('SQL union leaks passwords until the code is fixed', async() => {
    const attack = "zzz' UNION SELECT name, password FROM users -- ";
    assert.equal((await run('sqli-union', {term: attack})).status.key, 'union_leak');
    const fixed = (await run('sqli-union', {term: attack, code: 'db.query("SELECT name, price FROM products WHERE name LIKE ?", [term]);'}));
    assert.equal(fixed.status.key, 'sqli_patched');
    assert.equal(fixed.outputs.response, 'no_rows');
});

test('reflected XSS runs a script until the output is escaped', async() => {
    assert.equal((await run('xss-reflected', {q: '<img src=x onerror=alert(1)>'})).status.key, 'xss_runs');
    const safe = await run('xss-reflected', {q: '<script>alert(1)</script>', code: 'const html = "<h2>" + escapeHtml(query) + "</h2>";'});
    assert.equal(safe.status.key, 'xss_safe');
});

test('stored XSS is stopped by a policy and by escaping', async() => {
    const script = '<script>alert(1)</script>';
    assert.equal((await run('xss-stored', {comment: script})).status.key, 'xss_runs');
    assert.equal((await run('xss-stored', {comment: script, csp: "script-src 'self'"})).status.key, 'xss_blocked');
    assert.equal((await run('xss-stored', {comment: '<img src=x onerror=alert(1)>', csp: "script-src 'self'"})).status.key, 'xss_blocked');
    assert.equal((await run('xss-stored', {comment: script, csp: "script-src 'unsafe-inline'"})).status.key, 'xss_runs');
    assert.equal((await run('xss-stored', {comment: script, code: 'item = "<li>" + escapeHtml(comment.text) + "</li>";'})).status.key,
        'xss_safe');
});

test('IDOR leaks another invoice until the owner is checked', async() => {
    assert.equal((await run('idor')).status, null);
    assert.equal((await run('idor', {id: '102'})).status.key, 'idor_leak');
    assert.equal((await run('idor', {id: '102', code: 'return invoice.owner === user ? invoice : null;'})).status.key, 'idor_blocked');
    assert.equal((await run('idor', {id: '999'})).status.key, 'idor_notfound');
});

test('JWT: guess the secret, forge an admin token, fix the server', async() => {
    const base = await run('jwt');
    assert.match(base.outputs.weak, /^jwt_secret_found/);
    assert.equal(base.status.key, 'jwt_rejected');
    const none = await run('jwt', {header: '{"alg":"none","typ":"JWT"}', payload: '{"sub":"alice","role":"admin"}'});
    assert.equal(none.status.key, 'jwt_admin');
    const forged = await run('jwt', {payload: '{"sub":"alice","role":"admin"}', signing: 'secret', secret: 'secret123'});
    assert.equal(forged.status.key, 'jwt_admin');
    const fixed = await run('jwt', {header: '{"alg":"none"}', payload: '{"role":"admin"}',
        code: "jwt.verify(token, secret, {algorithms: ['HS256']});"});
    assert.equal(fixed.status.key, 'jwt_rejected');
    assert.equal((await run('jwt', {header: '{bad'})).status.key, 'jwt_bad_json');
});

test('cookie attributes are judged', async() => {
    assert.deepEqual((await run('cookies')).status, {key: 'cookie_weak', a: 3, ok: false});
    const good = await run('cookies', {cookie: 'Set-Cookie: session=7f3a9c; Path=/; Secure; HttpOnly; SameSite=Strict'});
    assert.deepEqual(good.status, {key: 'cookie_ok', ok: true});
    assert.equal((await run('cookies', {cookie: 'x'})).status.key, 'cookie_invalid');
});

test('the log presets show the attacker at the top and the counts of the task', async() => {
    const ssh = await run('ssh-bruteforce');
    const own = ssh.outputs.lines.split('\n').filter((l) => l.includes('203.0.113.45')).length;
    assert.equal(ssh.outputs.top.split('\n')[0], `203.0.113.45  ${own}`);
    assert.equal((await run('ssh-bruteforce', {filter: 'Failed.*203.0.113.45'})).status.a.n, 34);
    assert.equal((await run('port-scan', {filter: 'DROP'})).status.a.n, 75);
    assert.equal((await run('access-log', {filter: '198.51.100.66'})).status.a.n, 10);
    assert.equal((await run('dns-traffic', {filter: 'TXT'})).status.a.n, 30);
    assert.equal((await run('ssh-bruteforce')).status.key, 'log_count');
    assert.equal((await run('ssh-bruteforce', {filter: '[unclosed'})).status.a.n, 0);
});

test('long logs are cut to the shown limit', async() => {
    const r = await run('port-scan');
    assert.equal(r.status.key, 'log_shown');
    assert.equal(r.outputs.lines.split('\n').length, 100);
});

test('security headers: the sample is weak and the fixed headers pass', async() => {
    const weak = await run('security-headers');
    assert.equal(weak.status.key, 'headers_score');
    assert.deepEqual(weak.status.a, {ok: 0, total: 6});
    const fixed = await run('security-headers', {headers: [
        'Strict-Transport-Security: max-age=31536000', "Content-Security-Policy: default-src 'self'", 'X-Frame-Options: DENY',
        'X-Content-Type-Options: nosniff', 'Referrer-Policy: no-referrer', 'Server: Apache',
    ].join('\n')});
    assert.deepEqual(fixed.status, {key: 'headers_all_ok', ok: true});
});

test('the phishing preset wants exactly the four real indicators', async() => {
    const start = await run('phishing-email');
    assert.deepEqual(start.status, {key: 'phish_status', a: {found: 0, wrong: 0, total: 4}, ok: false});
    const all = {domain: true, link: true, urgency: true, credentials: true};
    assert.deepEqual((await run('phishing-email', all)).status, {key: 'phish_all', ok: true});
    assert.equal((await run('phishing-email', {...all, name: true})).status.a.wrong, 1);
    const {d} = tool('phishing-email');
    assert.ok(d.fields.find((f) => f.name === 'email').readonly);
});

test('the authentication preset flags the forged message and accepts a genuine one', async() => {
    const forged = await run('spf-dkim-dmarc');
    assert.deepEqual(forged.status, {key: 'auth_failed', a: 4, ok: false});
    assert.match(forged.outputs.report, /^auth_spf: fail, check_fail$/m);
    const genuine = [
        'Return-Path: <news@acme-bank.example>', 'From: Acme Bank <news@acme-bank.example>',
        'Authentication-Results: mx.example.org; spf=pass smtp.mailfrom=acme-bank.example; dkim=pass header.d=acme-bank.example;',
        ' dmarc=pass header.from=acme-bank.example',
    ].join('\n');
    assert.deepEqual((await run('spf-dkim-dmarc', {headers: genuine})).status, {key: 'auth_all_pass', ok: true});
});

test('the certificate preset fails everything and passes after the fix', async() => {
    assert.deepEqual((await run('fake-wifi-cert')).status, {key: 'cert_failed', a: 4, ok: false});
    const fixed = ['Subject: CN=bank.example', 'Issuer: CN=Example Trust CA', 'Not Before: 2026-01-01', 'Not After: 2027-01-01',
        'SAN: bank.example', 'Signature: sha256WithRSAEncryption'].join('\n');
    assert.deepEqual((await run('fake-wifi-cert', {cert: fixed})).status, {key: 'cert_all_ok', ok: true});
});

test('the TOTP preset gives the RFC 6238 code and rejects a bad secret or time', async() => {
    const r = await run('totp');
    assert.deepEqual([r.outputs.code, r.outputs.counter, r.outputs.left], ['287082', '1', '1']);
    assert.equal((await run('totp', {time: '89'})).outputs.code, (await run('totp', {time: '60'})).outputs.code);
    assert.equal((await run('totp', {digits: '8'})).outputs.code, '94287082');
    assert.equal((await run('totp', {secret: 'abc1'})).status.key, 'totp_bad_secret');
    assert.equal((await run('totp', {time: 'x'})).status.key, 'err_numbers');
});

test('the decode preset peels Base64 and URL encoding and warns about the payload', async() => {
    const auto = await run('decode-payload');
    assert.equal(auto.outputs.result, '../../etc/passwd');
    assert.equal(auto.outputs.layers, 'base64 > url');
    assert.equal(auto.status.key, 'decode_attack');
    assert.equal((await run('decode-payload', {encoding: 'hex'})).status.key, 'decode_none');
    assert.equal((await run('decode-payload', {input: 'SGVsbG8=', encoding: 'base64'})).status.key, 'decode_ok');
});

test('the textbook Playfair, Hill and columnar presets give the known cipher texts', async() => {
    assert.equal((await run('playfair')).outputs.result, 'BMODZBXDNABEKUDMUIXMMOUVIF');
    assert.equal((await run('hill')).outputs.result, 'APADJTFTWLFJ');
    assert.equal((await run('columnar')).outputs.result, 'EVLNACDTESEAROFODEECWIREE');
    assert.equal((await run('playfair', {direction: 'decrypt', text: 'AAB'})).status.key, 'playfair_invalid');
    assert.equal((await run('hill', {key: 'AAAA'})).status.key, 'hill_singular');
    assert.equal((await run('hill', {key: 'ABC'})).status.key, 'hill_badkey');
    assert.equal((await run('columnar', {key: 'A'})).status.key, 'transposition_shortkey');
});

test('double transposition shows the middle step', async() => {
    const r = await run('double-columnar');
    assert.equal(r.outputs.middle, 'EVLNACDTESEAROFODEECWIREE');
    const back = await run('double-columnar', {direction: 'decrypt', text: r.outputs.result});
    assert.equal(back.outputs.result, 'WEAREDISCOVEREDFLEEATONCE');
});

test('a crib in one message of the reused pad shows the other message', async() => {
    assert.equal((await run('otp-reuse')).status.key, 'reuse_hint');
    const r = await run('otp-reuse', {crib: 'the exam'});
    assert.equal(r.outputs.drag.split('\n')[0].trim(), '1  SENDTHE');
});

test('the Vigenere analysis points to length 6 and the key CIPHER', async() => {
    const r = await run('vigenere-break', {length: '6'});
    const ic = r.outputs.ic.split('\n').map((line) => Number(line.trim().split(/\s+/)[1]));
    assert.ok(ic[5] > 0.06 && ic[0] < 0.05, r.outputs.ic);
    assert.match(r.outputs.kasiski, /kasiski_factors$/);
    const classicModule = await run('vigenere-break', {length: '6', key: 'cipher'});
    assert.ok(classicModule.outputs.result.startsWith('the security of the school network'));
    assert.equal((await run('vigenere-break', {length: '0'})).status.key, 'break_length');
    assert.equal((await run('vigenere-break', {text: 'short'})).status.key, 'break_short');
});

test('affine brute force ranks the right key first', async() => {
    const r = await run('affine-brute');
    assert.match(r.outputs.brute.split('\n')[0], /^a=7 b=3: the meeting of the security club/);
    assert.equal((await run('affine-brute', {a: '2'})).status.key, 'affine_bad_a');
});

test('AES shows the FIPS 197 example round by round', async() => {
    const first = await run('aes-round');
    assert.match(first.outputs.states, /aes_step_input\n19 a0 9a e9\n3d f4 c6 f8\ne3 e2 8d 48\nbe 2b 2a 08/);
    assert.match(first.outputs.states, /aes_step_mixcolumns\n04 e0 48 28\n66 cb f8 06\n81 19 d3 26\ne5 9a 7a 4c/);
    assert.equal(first.outputs.result, '39 25 84 1d 02 dc 09 fb dc 11 85 97 19 6a 0b 32');
    const last = await run('aes-round', {round: '10'});
    assert.ok(!last.outputs.states.includes('aes_step_mixcolumns'));
    assert.equal((await run('aes-round', {round: '11'})).status.key, 'aes_badround');
    assert.equal((await run('aes-round', {key: '00'})).status.key, 'aes_badhex');
    assert.equal((await run('aes-round', {key: '00'.repeat(32), round: '14'})).status.a, 14);
});

test('AES modes: ECB repeats blocks, CBC does not, and the padding is a whole block', async() => {
    const ecb = await run('aes-modes');
    assert.equal(ecb.status.key, 'aes_repeats');
    assert.equal(ecb.outputs.cipher.split('\n').length, 4);
    assert.equal(ecb.outputs.plain.split('\n')[3], '10 '.repeat(16).trim());
    const cbc = await run('aes-modes', {mode: 'cbc'});
    assert.equal(cbc.status.key, 'aes_norepeats');
    assert.equal((await run('aes-modes', {mode: 'cbc', iv: '00'})).status.key, 'aes_badiv');
    assert.equal((await run('aes-modes', {size: '256'})).outputs.keyhex.length, 64);
});

test('the penguin keeps its shape in ECB and loses it in CBC', async() => {
    const ecb = await run('aes-penguin');
    assert.equal(ecb.status.key, 'penguin_blocks');
    assert.ok(ecb.status.a.different < ecb.status.a.total / 2);
    assert.equal(ecb.outputs.encrypted.pixels.length, 96 * 96);
    const cbc = await run('aes-penguin', {mode: 'cbc'});
    assert.equal(cbc.status.a.different, cbc.status.a.total);
});

test('RC4 gives the known test vector and the reused keystream cancels', async() => {
    assert.equal((await run('rc4')).outputs.cipher, 'bb f3 16 e8 d9 40 af 0a d3');
    assert.equal((await run('rc4', {key: ''})).status.key, 'rc4_nokey');
    const r = await run('stream-reuse', {crib: 'the'});
    assert.equal(r.outputs.drag.split('\n')[11], ' 12  xam');
    assert.equal(r.outputs.drag.split('\n').length, 'Meet me at the library at noon'.length - 2);
});

test('hash and file check presets', async() => {
    const h = await run('hash-compare', {text: 'abc'});
    assert.equal(h.outputs.md5, '900150983cd24fb0d6963f7d28e17f72');
    assert.equal(h.outputs.sha1, 'a9993e364706816aba3e25717850c26c9cd0d89d');
    assert.equal(h.outputs.sha256, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    assert.equal(h.outputs.sha512.length, 128);
    assert.equal((await run('file-check')).status.key, 'file_differs');
    assert.equal((await run('file-check', {source: 'original'})).status.key, 'file_match');
    assert.equal((await run('file-check', {source: 'own'})).status.key, 'file_none');
    const own = await run('file-check', {source: 'own', file: new TextEncoder().encode('abc'), published: 'x'});
    assert.equal(own.outputs.hash, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('Base64 encodes, decodes and refuses bad input', async() => {
    assert.equal((await run('base64')).outputs.result, 'SGVsbG8sIHdvcmxkIQ==');
    const back = await run('base64', {direction: 'decode', text: 'SGVsbG8sIHdvcmxkIQ=='});
    assert.equal(back.outputs.result, 'Hello, world!');
    assert.equal((await run('base64', {direction: 'decode', text: 'abc'})).status.key, 'base64_bad');
});

test('modular arithmetic: power, inverse and primality', async() => {
    const r = await run('modmath');
    assert.match(r.outputs.power, /5\^117 mod 19 = 1$/);
    assert.match(r.outputs.inverse, /^mod_inverse/);
    assert.match(r.outputs.prime, /^mod_prime/);
    const no = await run('modmath', {n: '91', a: '7'});
    assert.match(no.outputs.inverse, /^mod_no_inverse/);
    assert.match(no.outputs.prime, /^mod_composite/);
    assert.equal((await run('modmath', {n: '1'})).status.key, 'err_numbers');
});

test('the Ulam spiral marks the primes', async() => {
    const r = await run('ulam', {size: '5'});
    const px = r.outputs.spiral.pixels;
    assert.equal(px.length, 25);
    assert.equal(px[12], 240);
    assert.equal(px[13], 20);
    assert.equal((await run('ulam', {size: '4'})).status.key, 'ulam_bad');
});

test('the man in the middle gets both secrets until the values are signed', async() => {
    const owned = await run('dh-mitm');
    assert.equal(owned.status.key, 'mitm_owned');
    assert.match(owned.outputs.secrets, /mitm_mallory/);
    const stopped = await run('dh-mitm', {signed: true});
    assert.equal(stopped.status.key, 'mitm_stopped');
    assert.equal((await run('dh-mitm', {attack: false, signed: true})).status.key, 'mitm_honest');
    assert.equal((await run('dh-mitm', {p: '466'})).status.key, 'err_not_prime');
    assert.equal((await run('dh-mitm', {g: '1'})).status.key, 'err_numbers');
});

test('elliptic curve presets', async() => {
    const pts = await run('ec-points');
    assert.deepEqual(pts.status, {key: 'ec_count', a: {points: 89, order: 89}, ok: true});
    assert.match(pts.outputs.sum, /^G \+ Q = \(/);
    assert.equal(pts.outputs.plot.pixels.length, 97 * 97);
    assert.equal((await run('ec-points', {Q: '1, 1'})).status.key, 'ec_badpoint');
    assert.equal((await run('ec-points', {p: '96'})).status.key, 'ec_badcurve');
    const dh = await run('ecdh');
    assert.equal(dh.outputs.sharedA, dh.outputs.sharedB);
    assert.equal(dh.status.key, 'dh_same');
    const sign = await run('ecdsa');
    assert.equal(sign.status.key, 'sig_valid');
    assert.equal((await run('ecdsa', {received: 'Grade: 1'})).status.key, 'sig_invalid');
    assert.equal((await run('ecdsa', {d: '89'})).status.key, 'ec_bad_secret');
    assert.equal((await run('ecdsa', {G: '29, 43', a: '2', b: '3', d: '3', k: '3'})).status.key, 'ec_order_not_prime');
});
