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
 * SQL injection: login bypass and UNION extraction, with the fix (a prepared statement).
 *
 * @module     filter_cyberlab/modules/appsec_sqli-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {isParameterized, login, search, SHOP_DB} from '../lib/appsec-lazy';
import {formatRows} from '../lib/minisql-lazy';

const LOGIN_CODE = 'const sql = "SELECT * FROM users WHERE name = \'" + username + "\' AND password = \'" + password + "\'";\n' +
    'const rows = db.query(sql);';
const SEARCH_CODE = 'const sql = "SELECT name, price FROM products WHERE name LIKE \'%" + term + "%\'";\n' +
    'const rows = db.query(sql);';

const PASSWORDS = SHOP_DB.users.rows.map((r) => r[2]);

const keys = ['sql_err_syntax', 'sql_err_unknown_table', 'sql_err_unknown_column', 'sql_err_column_count', 'login_ok', 'login_fail',
    'no_rows', 'sqli_exploited', 'sqli_blocked', 'sqli_patched', 'sqli_error', 'union_leak'];

/**
 * Text of a query result.
 *
 * @param {Object} result
 * @param {Function} t
 * @param {Function} onRows how to show rows
 * @returns {string}
 */
const show = (result, t, onRows) => (result.ok ? onRows(result.rows) : t('sql_err_' + result.error));

const loginTool = (p) => ({
    fields: [
        {name: 'username', label: 'label_username', type: 'text', value: p.username || ''},
        {name: 'password', label: 'label_password', type: 'text', value: p.password || ''},
        {name: 'code', label: 'label_code', type: 'textarea', value: LOGIN_CODE},
    ],
    outputs: [{name: 'sql', label: 'label_sql'}, {name: 'response', label: 'label_response'}],
    keys,
    compute: (v, t) => {
        const patched = isParameterized(v.code);
        const {sql, result} = login(v.username, v.password, patched);
        const inLogin = result.ok && result.rows.length > 0;
        const tricky = /['"#]|--|\/\*/.test(v.username + v.password);
        let status = null;
        if (!result.ok) {
            status = {key: 'sqli_error', ok: false};
        } else if (inLogin && tricky && !patched) {
            status = {key: 'sqli_exploited', ok: false};
        } else if (patched) {
            status = {key: tricky ? 'sqli_blocked' : 'sqli_patched', ok: true};
        }
        return {
            outputs: {sql, response: show(result, t, (rows) => (rows.length ? t('login_ok', rows[0][1]) : t('login_fail')))},
            status,
        };
    },
});

const unionTool = (p) => ({
    fields: [
        {name: 'term', label: 'label_search', type: 'text', value: p.term || ''},
        {name: 'code', label: 'label_code', type: 'textarea', value: SEARCH_CODE},
    ],
    outputs: [{name: 'sql', label: 'label_sql'}, {name: 'response', label: 'label_response'}],
    keys,
    compute: (v, t) => {
        const patched = isParameterized(v.code);
        const {sql, result} = search(v.term, patched);
        let status = null;
        if (!result.ok) {
            status = {key: 'sqli_error', ok: false};
        } else if (result.rows.some((r) => PASSWORDS.includes(r[1]))) {
            status = {key: 'union_leak', ok: false};
        } else if (patched) {
            status = {key: 'sqli_patched', ok: true};
        }
        return {outputs: {sql, response: show(result, t, (rows) => (rows.length ? formatRows(rows) : t('no_rows')))}, status};
    },
});

/**
 * Descriptor of the tool.
 *
 * @param {Object} p scenario params
 * @returns {Object}
 */
export const describe = (p) => (p.tool === 'union' ? unionTool(p) : loginTool(p));
