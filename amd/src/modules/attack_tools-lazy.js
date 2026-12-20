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
 * Tools of the password attacks and access control exercises: cracking stored hashes and the access control matrix.
 *
 * @module     filter_cyberlab/modules/attack_tools-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {HASH_TYPES, MAX_HASHES, parseEntries, parseCaptures, crack, mfaVerdicts, MFA_METHODS, parseMatrix, compareMatrix,
    views, ACCESS} from '../lib/attacks-lazy';
import {humanDuration} from '../lib/password-lazy';
import {textField, selectField, checkField, numberField, output, failed} from './fields-lazy';

const TYPES = [['md5', 'hash_md5'], ['ntlm', 'hash_ntlm'], ['sha256salt', 'hash_sha256salt'], ['bcrypt', 'hash_bcrypt'],
    ['netntlmv2', 'hash_netntlmv2']];
const CHARSETS = [['none', 'charset_none'], ['digits', 'charset_digits'], ['lower', 'charset_lower'],
    ['lowerdigits', 'charset_lowerdigits']];

const CHARSET_TEXT = {digits: '0123456789', lower: 'abcdefghijklmnopqrstuvwxyz',
    lowerdigits: 'abcdefghijklmnopqrstuvwxyz0123456789'};

const crackTool = (p) => ({
    fields: [selectField(p, 'type', 'label_hashtype', TYPES), textField(p, 'hashes', 'label_hashes'),
        checkField(p, 'dictionary', 'label_dictionary', true), checkField(p, 'rule_cap', 'label_rule_cap'),
        checkField(p, 'rule_digits', 'label_rule_digits'), checkField(p, 'rule_leet', 'label_rule_leet'),
        checkField(p, 'rule_bang', 'label_rule_bang'), selectField(p, 'charset', 'label_charset', CHARSETS),
        numberField(p, 'maxlen', 'label_maxlen', 4)],
    outputs: [output('results', 'label_cracked'), output('hashcount', 'label_hashes_done'), output('estimate', 'label_estimate')],
    keys: ['crack_none', 'crack_some', 'crack_all', 'crack_limit', 'crack_bad', 'how_dictionary', 'how_rules', 'how_brute',
        'dur_second', 'dur_minute', 'dur_hour', 'dur_day', 'dur_year', 'dur_centuries'],
    compute: (v, t) => {
        const type = HASH_TYPES[v.type] || HASH_TYPES.md5;
        const entries = v.type === 'netntlmv2' ? parseCaptures(v.hashes) :
            parseEntries(v.hashes, type.salted, !!type.caseSensitive);
        if (entries === null) {
            return failed('crack_bad');
        }
        const charset = CHARSET_TEXT[v.charset] || '';
        const maxLength = Math.max(1, Math.min(8, parseInt(v.maxlen, 10) || 1));
        const r = crack({type: HASH_TYPES[v.type] ? v.type : 'md5', entries, dictionary: !!v.dictionary,
            rules: {cap: !!v.rule_cap, digits: !!v.rule_digits, leet: !!v.rule_leet, bang: !!v.rule_bang}, charset, maxLength});
        const seconds = humanDuration(r.hashes / type.rate);
        const lines = r.found.map((f) => `${f.user}: ${f.password}  (${t('how_' + f.how)}, ${f.hashes})`)
            .concat(r.left.map((u) => `${u}: ?`));
        let key = 'crack_some';
        if (r.found.length === 0) {
            key = 'crack_none';
        } else if (r.left.length === 0) {
            key = 'crack_all';
        }
        return {
            outputs: {results: lines.join('\n'), hashcount: String(r.hashes),
                estimate: t('dur_' + seconds.unit, seconds.value < 10 ? seconds.value.toFixed(3) :
                    String(Math.round(seconds.value)))},
            status: r.truncated ? {key: 'crack_limit', a: type.maxHashes || MAX_HASHES, ok: true} :
                {key, a: {found: r.found.length, total: entries.length}, ok: r.found.length === 0},
        };
    },
});

const mfaTool = (p) => ({
    fields: [selectField(p, 'method', 'label_mfa_method', MFA_METHODS.map((m) => [m, 'mfa_' + m]))],
    outputs: [output('results', 'label_mfa_results')],
    keys: ['mfa_all', 'mfa_some', 'mfa_resists', 'mfa_falls', 'mfa_attack_phish', 'mfa_attack_simswap', 'mfa_attack_fatigue',
        'mfa_attack_malware'],
    compute: (v, t) => {
        const rows = mfaVerdicts(v.method) || mfaVerdicts(MFA_METHODS[0]);
        const falls = rows.filter((r) => !r.resists).length;
        const results = rows.map((r) => `${t('mfa_attack_' + r.attack)}: ${t(r.resists ? 'mfa_resists' : 'mfa_falls')}`).join('\n');
        return {outputs: {results}, status: falls === 0 ? {key: 'mfa_all', ok: true} : {key: 'mfa_some', a: falls, ok: false}};
    },
});

const accessTool = (p) => ({
    fields: [textField(p, 'matrix', 'label_rights')],
    outputs: [output('acl', 'label_acl'), output('caps', 'label_capabilities'), output('excess', 'label_excess'),
        output('missing', 'label_missing')],
    keys: ['access_ok', 'access_excess', 'access_missing', 'access_bad'],
    compute: (v) => {
        const {matrix, error} = parseMatrix(v.matrix);
        if (error !== null) {
            return failed('access_bad', error);
        }
        const {acl, capabilities} = views(matrix);
        const {excess, missing} = compareMatrix(matrix);
        const outputs = {acl, caps: capabilities, excess: excess.join('\n'), missing: missing.join('\n')};
        if (excess.length) {
            return {outputs, status: {key: 'access_excess', a: excess.length, ok: false}};
        }
        return missing.length ? {outputs, status: {key: 'access_missing', a: missing.length, ok: false}} :
            {outputs, status: {key: 'access_ok', ok: true}};
    },
});

/** Users and resources of the exercise, for the task text. */
export const NAMES = ACCESS;

/** The tools, by the tool name of the scenario. */
export const TOOLS = {crack: crackTool, access: accessTool, mfa: mfaTool};
