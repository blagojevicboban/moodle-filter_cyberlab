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
 * Web application and OS security simulations: CSRF, web server hardening, privilege escalation,
 * malware classification, 3-2-1 backup/ransomware recovery, and OAuth 2.0 + PKCE.
 *
 * Pure functions; everything runs locally on simulated objects.
 *
 * @module     filter_cyberlab/lib/webos-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {utf8, toBase64, fromHex} from './bytes-lazy';
import {sha256} from './hashes-lazy';

/**
 * Simulate a cross-site POST transfer from evil.example to bank.school.example.
 *
 * @param {Object} cfg {to, amount, sameSite, checkToken, checkOrigin, requestToken}
 * @returns {{blocked: boolean, reasons: string[], trace: string[]}}
 */
export const simulateCsrf = (cfg) => {
    const serverToken = 'tok_9f8e7d6c5b4a';
    const reasons = [];
    const cookieSent = cfg.sameSite === 'None';
    if (!cookieSent) {
        reasons.push('samesite');
    }
    if (cfg.checkOrigin) {
        reasons.push('origin');
    }
    if (cfg.checkToken && String(cfg.requestToken || '').trim() !== serverToken) {
        reasons.push('token');
    }
    const blocked = reasons.length > 0;
    const trace = [
        'POST https://bank.school.example/transfer HTTP/1.1',
        'Origin: https://evil.example',
        `Cookie: ${cookieSent ? 'session=alice_auth_cookie' : '(not sent: SameSite=' + cfg.sameSite + ')'}`,
        `Body: to=${cfg.to || 'attacker'}&amount=${cfg.amount || 500}&csrf=${cfg.requestToken || ''}`,
        '',
        blocked ?
            `Server response: 403 Forbidden (blocked by: ${reasons.join(', ')})` :
            `Server response: 200 OK — Transferred ${cfg.amount || 500} EUR to ${cfg.to || 'attacker'}!`,
    ];
    return {blocked, reasons, trace};
};

/**
 * Audit a simulated Apache/nginx web server configuration.
 *
 * @param {Object} cfg {dirListing, serverTokens, serverStatus, unusedModules, logging}
 * @returns {{ok: boolean, issues: string[], probes: string[]}}
 */
export const auditWebServer = (cfg) => {
    const issues = [];
    if (cfg.dirListing) {
        issues.push('dir_listing');
    }
    if (cfg.serverTokens !== 'Prod') {
        issues.push('server_tokens');
    }
    if (cfg.serverStatus) {
        issues.push('server_status');
    }
    if (cfg.unusedModules) {
        issues.push('unused_modules');
    }
    if (!cfg.logging) {
        issues.push('no_logging');
    }
    const header = cfg.serverTokens === 'Prod' ? 'Server: Apache' : 'Server: Apache/2.4.57 (Debian) OpenSSL/3.0.11 PHP/8.2.9';
    const probes = [
        `HEAD / -> ${header}`,
        `GET /uploads/ -> ${cfg.dirListing ? '200 OK (Index of /uploads: backup.sql, grades.csv)' : '403 Forbidden'}`,
        `GET /server-status -> ${cfg.serverStatus ? '200 OK (active clients & URLs leaked)' : '404 Not Found'}`,
        `Loaded modules: ${cfg.unusedModules ? 'mod_dav, mod_status, mod_autoindex (unneeded)' : 'minimal core only'}`,
        `Audit log: ${cfg.logging ? 'enabled (/var/log/apache2/access.log)' : 'DISABLED'}`,
    ];
    return {ok: issues.length === 0, issues, probes};
};

/** Simulated Linux privilege escalation audit items. */
export const PRIVESC_ITEMS = [
    {id: 'suid_passwd', vulnerable: false, line: '-rwsr-xr-x root root /usr/bin/passwd'},
    {id: 'suid_find', vulnerable: true, line: '-rwsr-xr-x root root /usr/bin/find  (GTFOBins: find . -exec /bin/sh -p \\;)'},
    {id: 'sudo_vim', vulnerable: true, line: 'sudo -l: (root) NOPASSWD: /usr/bin/vim'},
    {id: 'sudo_ls', vulnerable: false, line: 'sudo -l: (backup) /usr/bin/ls /var/backups'},
    {id: 'cron_writable', vulnerable: true, line: '-rwxrwxrwx root root /etc/cron.d/nightly-backup.sh (runs every 5 min as root)'},
    {id: 'cron_safe', vulnerable: false, line: '-rw-r--r-- root root /etc/cron.daily/logrotate'},
];

/**
 * Score selected privilege escalation vectors.
 *
 * @param {string} selectedText comma/space/newline separated IDs
 * @returns {{ok: boolean, found: string[], missed: string[], wrong: string[]}}
 */
export const scorePrivesc = (selectedText) => {
    const chosen = new Set(String(selectedText || '').toLowerCase().split(/[\s,;]+/).filter(Boolean));
    const expected = PRIVESC_ITEMS.filter((i) => i.vulnerable).map((i) => i.id);
    const found = expected.filter((id) => chosen.has(id));
    const missed = expected.filter((id) => !chosen.has(id));
    const wrong = Array.from(chosen).filter((id) => !expected.includes(id));
    return {ok: missed.length === 0 && wrong.length === 0, found, missed, wrong};
};

/** Malware samples with observable behaviour and IOCs. */
export const MALWARE_SAMPLES = [
    {
        id: 'S1', type: 'ransomware',
        summary: 'Encrypts Documents/*.docx with AES+RSA, drops README_DECRYPT.txt, deletes Volume Shadow Copies.',
        ioc: 'SHA256: 8f1e...42a1 | Note: README_DECRYPT.txt',
    },
    {
        id: 'S2', type: 'worm',
        summary: 'Scans TCP/445 across 192.168.1.0/24 and copies itself to other hosts with no user click.',
        ioc: 'SMB scan 192.168.1.0/24 | Process: svchost32.exe',
    },
    {
        id: 'S3', type: 'trojan',
        summary: 'Disguised as FreePDFConverter.exe; installs a hidden remote access agent on launch.',
        ioc: 'File: FreePDFConverter.exe | C2: update-pdf.bad.example',
    },
    {
        id: 'S4', type: 'spyware',
        summary: 'Hooks keyboard events and screenshots banking tabs, exfiltrating logs every 10 minutes.',
        ioc: 'HKCU\\...\\Run\\KeyHelper | DNS: log.collect.example',
    },
    {
        id: 'S5', type: 'backdoor',
        summary: 'Opens a persistent reverse shell on TCP/4444 bypassing normal login authentication.',
        ioc: 'Outbound TCP 203.0.113.77:4444 every 60s',
    },
    {
        id: 'S6', type: 'virus',
        summary: 'Attaches its own code to existing .exe binaries on a USB drive and runs when they are opened.',
        ioc: 'Modified PE entry points on removable drive E:',
    },
];

/**
 * Grade a malware classification mapping ("S1=ransomware, S2=worm, ...").
 *
 * @param {string} answerText
 * @returns {{ok: boolean, correct: number, total: number, details: string[]}}
 */
export const gradeMalware = (answerText) => {
    const map = {};
    String(answerText || '').split(/[\n,;]+/).forEach((part) => {
        const m = part.trim().match(/^([a-z0-9]+)\s*[:=]\s*([a-z]+)$/i);
        if (m) {
            map[m[1].toUpperCase()] = m[2].toLowerCase();
        }
    });
    let correct = 0;
    const details = MALWARE_SAMPLES.map((s) => {
        const got = map[s.id] || '-';
        const ok = got === s.type;
        if (ok) {
            correct++;
        }
        return `${s.id}: ${got} -> ${ok ? 'OK' : 'X'}`;
    });
    return {ok: correct === MALWARE_SAMPLES.length, correct, total: MALWARE_SAMPLES.length, details};
};

/**
 * Evaluate a backup & recovery strategy against a ransomware scenario (3-2-1 rule + immutability + encryption).
 *
 * @param {Object} cfg {copies, media, offsite, immutable, encrypted}
 * @returns {{ok: boolean, missing: string[], outcome: string}}
 */
export const evaluateBackup = (cfg) => {
    const missing = [];
    if (Number(cfg.copies) < 3) {
        missing.push('copies');
    }
    if (Number(cfg.media) < 2) {
        missing.push('media');
    }
    if (!cfg.offsite) {
        missing.push('offsite');
    }
    if (!cfg.immutable) {
        missing.push('immutable');
    }
    if (!cfg.encrypted) {
        missing.push('encrypted');
    }
    const ok = missing.length === 0;
    const outcome = ok ?
        'Primary server and online NAS were encrypted by ransomware, but the encrypted offline offsite copy is intact. ' +
            'Full restore succeeded without paying ransom.' :
        `Recovery at risk: missing ${missing.join(', ')}. Ransomware could wipe online backups or leak unencrypted copies.`;
    return {ok, missing, outcome};
};

/**
 * Base64url helper from hex SHA-256 for PKCE S256.
 *
 * @param {string} verifier
 * @returns {string}
 */
export const pkceChallenge = (verifier) => {
    const digest = fromHex(sha256(utf8(String(verifier || ''))));
    return toBase64(digest).replace(/\+/g, '-').replace(/\//g, '_').replace(/[=]+$/, '');
};

/**
 * Simulate OAuth 2.0 Authorization Code flow with PKCE and redirect_uri validation.
 *
 * @param {Object} cfg {redirectUri, strictRedirect, usePkce, verifier, attackerIntercept}
 * @returns {{ok: boolean, reason: string, steps: string[]}}
 */
export const simulateOauth = (cfg) => {
    const allowed = 'https://app.school.example/callback';
    const uri = String(cfg.redirectUri || allowed).trim();
    const verifier = String(cfg.verifier || 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk').trim();
    const challenge = pkceChallenge(verifier);
    const code = 'auth_code_73a91f';
    const steps = [
        `1. Client redirects user to /authorize?response_type=code&redirect_uri=${uri}` +
            (cfg.usePkce ? `&code_challenge=${challenge}&code_challenge_method=S256` : ''),
    ];
    if (uri !== allowed && cfg.strictRedirect) {
        steps.push(`2. Auth Server REJECTS request: redirect_uri "${uri}" is not in exact allowlist (${allowed}).`);
        return {ok: true, reason: 'blocked_redirect', steps};
    }
    steps.push(`2. Auth Server issues code=${code} to ${uri}`);
    if (uri !== allowed) {
        if (cfg.usePkce) {
            steps.push('3. Attacker at evil callback intercepts code, tries /token WITHOUT code_verifier -> 400 invalid_grant!');
            return {ok: true, reason: 'blocked_pkce', steps};
        }
        steps.push('3. Attacker at evil callback exchanges stolen code at /token -> ACCESS TOKEN STOLEN!');
        return {ok: false, reason: 'stolen', steps};
    }
    if (cfg.attackerIntercept) {
        if (cfg.usePkce) {
            steps.push('3. Attacker intercepts code on local device, but lacks code_verifier -> /token REJECTED (PKCE S256).');
            return {ok: true, reason: 'blocked_pkce', steps};
        }
        steps.push('3. Attacker intercepts code and exchanges it at /token without PKCE -> ACCESS TOKEN STOLEN!');
        return {ok: false, reason: 'stolen_no_pkce', steps};
    }
    steps.push('3. Client posts code + code_verifier to /token -> S256(verifier) == challenge -> Access Token issued.');
    return {ok: true, reason: 'ok', steps};
};
