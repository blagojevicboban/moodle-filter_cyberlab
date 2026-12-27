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
 * Security headers: judge the headers of an HTTP response.
 *
 * @module     filter_cyberlab/modules/forensics_headers-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {analyzeHeaders} from '../lib/forensics-lazy';

const SAMPLE = [
    'HTTP/1.1 200 OK', 'Server: Apache/2.4.49 (Unix)', 'X-Powered-By: PHP/7.4.3', 'Content-Type: text/html; charset=UTF-8',
    'Set-Cookie: session=7f3a9c; Path=/',
].join('\n');

/**
 * Descriptor of the tool.
 *
 * @param {Object} p scenario params
 * @returns {Object}
 */
export const describe = (p) => ({
    fields: [{name: 'headers', label: 'label_headers', type: 'textarea', value: p.headers || SAMPLE}],
    outputs: [{name: 'report', label: 'label_header_report'}],
    keys: ['hdr_hsts', 'hdr_csp', 'hdr_frame', 'hdr_nosniff', 'hdr_referrer', 'hdr_server', 'hdr_pass', 'hdr_fail', 'headers_score',
        'headers_all_ok'],
    compute: (v, t) => {
        const rows = analyzeHeaders(v.headers);
        const bad = rows.filter((r) => !r.ok).length;
        const score = {key: 'headers_score', a: {ok: rows.length - bad, total: rows.length}, ok: false};
        return {
            outputs: {report: rows.map((r) => `${t('hdr_' + r.id)}: ${t(r.ok ? 'hdr_pass' : 'hdr_fail')}`).join('\n')},
            status: bad ? score : {key: 'headers_all_ok', ok: true},
        };
    },
});
