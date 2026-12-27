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
 * Log forensics: search simulated logs for an attack, and decode encoded payloads.
 *
 * @module     filter_cyberlab/modules/forensics_logs-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {LOGS, filterLines, topAddresses, decodeAuto, decodeAs} from '../lib/forensics-lazy';
import {TOOLS as STEGO_TOOLS} from './stego_tools-lazy';
import {TOOLS as WEBOS_TOOLS} from './webos_tools-lazy';
import {TOOLS as INTRO_TOOLS} from './intro_tools-lazy';

const MAX_LINES = 100;

const logsTool = (p) => {
    const text = (LOGS[p.log] || LOGS.ssh)();
    return {
        fields: [{name: 'filter', label: 'label_filter', type: 'text', value: p.filter || ''}],
        outputs: [{name: 'lines', label: 'label_log_lines'}, {name: 'top', label: 'label_top_addresses'}],
        keys: ['log_count', 'log_shown'],
        compute: (v) => {
            const lines = filterLines(text, v.filter);
            return {
                outputs: {
                    lines: lines.slice(0, MAX_LINES).join('\n'),
                    top: topAddresses(lines).map(([ip, n]) => `${ip}  ${n}`).join('\n'),
                },
                status: {
                    key: lines.length > MAX_LINES ? 'log_shown' : 'log_count', a: {n: lines.length, shown: MAX_LINES}, ok: true,
                },
            };
        },
    };
};

const MALICIOUS = /\.\.\/|<script|union\s+select|\/etc\/passwd|cmd\.exe|powershell|onerror=/i;

const decodeTool = (p) => ({
    fields: [
        {name: 'input', label: 'label_encoded', type: 'textarea', value: p.input || ''},
        {
            name: 'encoding', label: 'label_encoding', type: 'select', value: 'auto',
            options: ['auto', 'base64', 'hex', 'url'].map((value) => ({value, label: 'enc_' + value})),
        },
    ],
    outputs: [{name: 'result', label: 'label_decoded'}, {name: 'layers', label: 'label_layers'}],
    keys: ['decode_none', 'decode_ok', 'decode_attack'],
    compute: (v) => {
        const one = v.encoding === 'auto' ? null : decodeAs(v.input, v.encoding);
        const {layers, text} = v.encoding === 'auto' ? decodeAuto(v.input) : {layers: one === null ? [] : [v.encoding], text: one};
        if (text === null || layers.length === 0) {
            return {outputs: {result: '', layers: ''}, status: {key: 'decode_none', ok: false}};
        }
        return {
            outputs: {result: text, layers: layers.join(' > ')},
            status: MALICIOUS.test(text) ? {key: 'decode_attack', ok: false} : {key: 'decode_ok', a: layers.length, ok: true},
        };
    },
});

const EXTRA_TOOLS = {...STEGO_TOOLS, ...WEBOS_TOOLS, ...INTRO_TOOLS};

/**
 * Descriptor of the tool.
 *
 * @param {Object} p scenario params
 * @returns {Object}
 */
export const describe = (p) => (p.tool === 'decode' ? decodeTool(p) : (EXTRA_TOOLS[p.tool] || logsTool)(p));
