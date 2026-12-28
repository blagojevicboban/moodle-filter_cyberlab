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
 * Web & OS security tools: CSRF, web server hardening, privilege escalation, malware classification,
 * 3-2-1 backups, and OAuth 2.0 + PKCE.
 *
 * @module     filter_cyberlab/modules/webos_tools-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {
    simulateCsrf, auditWebServer, PRIVESC_ITEMS, scorePrivesc,
    MALWARE_SAMPLES, gradeMalware, evaluateBackup, simulateOauth,
} from '../lib/webos-lazy';
import {lineField, textField, numberField, selectField, checkField, output} from './fields-lazy';

const SAMESITE_OPTS = [
    ['None', 'csrf_samesite_none'],
    ['Lax', 'csrf_samesite_lax'],
    ['Strict', 'csrf_samesite_strict'],
];

const TOKEN_OPTS = [
    ['Full', 'webserver_tokens_full'],
    ['Prod', 'webserver_tokens_prod'],
];

const csrfTool = (p) => ({
    fields: [
        lineField(p, 'to', 'label_csrf_to', 'attacker'),
        numberField(p, 'amount', 'label_csrf_amount', p.amount || 500),
        selectField(p, 'sameSite', 'label_csrf_samesite', SAMESITE_OPTS),
        checkField(p, 'checkToken', 'label_csrf_checktoken', false),
        checkField(p, 'checkOrigin', 'label_csrf_checkorigin', false),
    ],
    outputs: [output('trace', 'label_csrf_trace')],
    keys: ['csrf_vulnerable', 'csrf_blocked', 'csrf_reason_samesite', 'csrf_reason_origin', 'csrf_reason_token'],
    compute: (v, t) => {
        const res = simulateCsrf(v);
        return {
            outputs: {trace: res.trace.join('\n')},
            status: {key: res.blocked ? 'csrf_blocked' : 'csrf_vulnerable',
                a: res.reasons.map((r) => t('csrf_reason_' + r)).join(', '), ok: res.blocked},
        };
    },
});

const webserverTool = (p) => ({
    fields: [
        checkField(p, 'dirListing', 'label_ws_dirlisting', true),
        selectField(p, 'serverTokens', 'label_ws_tokens', TOKEN_OPTS),
        checkField(p, 'serverStatus', 'label_ws_status', true),
        checkField(p, 'unusedModules', 'label_ws_modules', true),
        checkField(p, 'logging', 'label_ws_logging', false),
    ],
    outputs: [output('probes', 'label_ws_probes')],
    keys: ['ws_hardened', 'ws_issues'],
    compute: (v) => {
        const res = auditWebServer(v);
        return {
            outputs: {probes: res.probes.join('\n')},
            status: {key: res.ok ? 'ws_hardened' : 'ws_issues', a: res.issues.length, ok: res.ok},
        };
    },
});

const privescTool = (p) => ({
    fields: [
        lineField(p, 'selected', 'label_privesc_selected', ''),
    ],
    outputs: [
        output('audit', 'label_privesc_audit'),
        output('result', 'label_result'),
    ],
    keys: ['privesc_ok', 'privesc_partial', 'privesc_result'],
    compute: (v, t) => {
        const audit = PRIVESC_ITEMS.map((i) => `[${i.id}] ${i.line}`).join('\n');
        const res = scorePrivesc(v.selected);
        const summary = t('privesc_result',
            {found: res.found.length, missed: res.missed.length, wrong: res.wrong.length});
        return {
            outputs: {audit, result: summary},
            status: {key: res.ok ? 'privesc_ok' : 'privesc_partial',
                a: {found: res.found.length, wrong: res.wrong.length}, ok: res.ok},
        };
    },
});

const malwareTool = (p) => ({
    fields: [
        textField(p, 'answers', 'label_malware_answers', 'S1=\nS2=\nS3=\nS4=\nS5=\nS6='),
    ],
    outputs: [
        output('samples', 'label_malware_samples'),
        output('score', 'label_result'),
    ],
    keys: ['malware_ok', 'malware_partial',
        ...MALWARE_SAMPLES.map((s) => `malware_sample_${s.id.toLowerCase()}`)],
    compute: (v, t) => {
        const samples = MALWARE_SAMPLES
            .map((s) => `${s.id}: ${t('malware_sample_' + s.id.toLowerCase())}\n    IOC: ${s.ioc}`).join('\n\n');
        const res = gradeMalware(v.answers);
        return {
            outputs: {samples, score: res.details.join('\n')},
            status: {key: res.ok ? 'malware_ok' : 'malware_partial',
                a: {correct: res.correct, total: res.total}, ok: res.ok},
        };
    },
});

const backupTool = (p) => ({
    fields: [
        numberField(p, 'copies', 'label_backup_copies', p.copies || 1),
        numberField(p, 'media', 'label_backup_media', p.media || 1),
        checkField(p, 'offsite', 'label_backup_offsite', false),
        checkField(p, 'immutable', 'label_backup_immutable', false),
        checkField(p, 'encrypted', 'label_backup_encrypted', false),
    ],
    outputs: [output('outcome', 'label_result')],
    keys: ['backup_ok', 'backup_risk', 'backup_outcome_ok', 'backup_outcome_risk', 'backup_missing_copies', 'backup_missing_media',
        'backup_missing_offsite', 'backup_missing_immutable', 'backup_missing_encrypted'],
    compute: (v, t) => {
        const res = evaluateBackup(v);
        const missing = res.missing.map((m) => t('backup_missing_' + m)).join(', ');
        return {
            outputs: {outcome: t(res.ok ? 'backup_outcome_ok' : 'backup_outcome_risk')},
            status: {key: res.ok ? 'backup_ok' : 'backup_risk', a: missing, ok: res.ok},
        };
    },
});

const oauthTool = (p) => ({
    fields: [
        lineField(p, 'redirectUri', 'label_oauth_redirect', 'https://evil.example/cb'),
        checkField(p, 'strictRedirect', 'label_oauth_strict', false),
        checkField(p, 'usePkce', 'label_oauth_pkce', false),
        checkField(p, 'attackerIntercept', 'label_oauth_intercept', false),
    ],
    outputs: [output('trace', 'label_oauth_trace')],
    keys: ['oauth_safe', 'oauth_stolen'],
    compute: (v) => {
        const res = simulateOauth(v);
        return {
            outputs: {trace: res.steps.join('\n')},
            status: {key: res.ok ? 'oauth_safe' : 'oauth_stolen', ok: res.ok},
        };
    },
});

/** Web and OS security tools, by tool name. */
export const TOOLS = {
    csrf: csrfTool,
    webserver: webserverTool,
    privesc: privescTool,
    malware: malwareTool,
    backup: backupTool,
    oauth: oauthTool,
};
