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
 * Cross-site scripting: reflected and stored, with output escaping and a Content-Security-Policy.
 *
 * @module     filter_cyberlab/modules/appsec_xss-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {escapeHtml, escapesOutput, scriptVectors, cspBlocksInline} from '../lib/appsec-lazy';

const REFLECTED_CODE = 'const html = "<h2>Results for " + query + "</h2>";';
const STORED_CODE = 'const item = "<li>" + comment.text + "</li>";';
const keys = ['xss_runs', 'xss_blocked', 'xss_safe'];

const reflected = (p) => ({
    fields: [
        {name: 'q', label: 'label_search', type: 'text', value: p.q || ''},
        {name: 'code', label: 'label_code', type: 'textarea', value: REFLECTED_CODE},
    ],
    outputs: [{name: 'html', label: 'label_html'}],
    keys,
    compute: (v) => {
        const patched = escapesOutput(v.code);
        const html = `<h2>Results for ${patched ? escapeHtml(v.q) : v.q}</h2>`;
        const runs = scriptVectors(html).length > 0;
        let status = null;
        if (runs) {
            status = {key: 'xss_runs', ok: false};
        } else if (patched) {
            status = {key: 'xss_safe', ok: true};
        }
        return {outputs: {html}, status};
    },
});

const stored = (p) => ({
    fields: [
        {name: 'comment', label: 'label_comment', type: 'text', value: p.comment || ''},
        {name: 'csp', label: 'label_csp', type: 'text', value: p.csp || ''},
        {name: 'code', label: 'label_code', type: 'textarea', value: STORED_CODE},
    ],
    outputs: [{name: 'html', label: 'label_html'}],
    keys,
    compute: (v) => {
        const patched = escapesOutput(v.code);
        const item = patched ? escapeHtml(v.comment) : v.comment;
        const html = `<ul>\n  <li>Great course!</li>\n  <li>${item}</li>\n</ul>`;
        const vectors = scriptVectors(html);
        const blocked = vectors.includes('script') && vectors.length === 1 && cspBlocksInline(v.csp);
        let status = null;
        if (vectors.length && !blocked) {
            status = {key: 'xss_runs', ok: false};
        } else if (blocked) {
            status = {key: 'xss_blocked', ok: true};
        } else if (patched) {
            status = {key: 'xss_safe', ok: true};
        }
        return {outputs: {html}, status};
    },
});

/**
 * Descriptor of the tool.
 *
 * @param {Object} p scenario params
 * @returns {Object}
 */
export const describe = (p) => (p.tool === 'stored' ? stored(p) : reflected(p));
