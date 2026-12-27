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
 * Insecure cookies: HttpOnly, Secure and SameSite.
 *
 * @module     filter_cyberlab/modules/appsec_cookies-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {parseCookie} from '../lib/appsec-lazy';

/**
 * Descriptor of the tool.
 *
 * @param {Object} p scenario params
 * @returns {Object}
 */
export const describe = (p) => ({
    fields: [{name: 'cookie', label: 'label_cookie', type: 'text', value: p.cookie || 'Set-Cookie: session=7f3a9c; Path=/'}],
    outputs: [
        {name: 'js', label: 'label_js_read'}, {name: 'http', label: 'label_sent_http'}, {name: 'cross', label: 'label_cross_site'},
    ],
    keys: ['yes', 'no', 'cookie_ok', 'cookie_weak', 'cookie_invalid'],
    compute: (v, t) => {
        const c = parseCookie(v.cookie);
        if (!c) {
            return {outputs: {}, status: {key: 'cookie_invalid', ok: false}};
        }
        const issues = [!c.httpOnly, !c.secure, c.sameSite !== 'strict' && c.sameSite !== 'lax'].filter(Boolean).length;
        return {
            outputs: {
                js: t(c.httpOnly ? 'no' : 'yes'), http: t(c.secure ? 'no' : 'yes'),
                cross: t(c.sameSite === 'strict' || c.sameSite === 'lax' ? 'no' : 'yes'),
            },
            status: issues ? {key: 'cookie_weak', a: issues, ok: false} : {key: 'cookie_ok', ok: true},
        };
    },
});
