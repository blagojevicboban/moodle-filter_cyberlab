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
 * Classic ciphers: Caesar, Vigenere and frequency analysis; the other tools are in classic_tools.
 *
 * @module     filter_cyberlab/modules/crypto_classic-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {caesar, caesarBruteForce, vigenere, letterFrequencies, guessCaesarShift, ENGLISH_FREQ} from '../lib/classic-lazy';
import {TOOLS} from './classic_tools-lazy';

const DIRECTIONS = [{value: 'encrypt', label: 'dir_encrypt'}, {value: 'decrypt', label: 'dir_decrypt'}];

/**
 * Descriptor of the tool.
 *
 * @param {Object} p scenario params
 * @returns {Object}
 */
export const describe = (p) => {
    if (TOOLS[p.tool]) {
        return TOOLS[p.tool](p);
    }
    const text = {name: 'text', label: 'label_text', type: 'textarea', value: p.text || ''};
    const direction = {name: 'direction', label: 'label_direction', type: 'select', options: DIRECTIONS,
        value: p.direction === 'decrypt' ? 'decrypt' : 'encrypt'};
    if (p.tool === 'vigenere') {
        return {
            fields: [text, {name: 'key', label: 'label_key', type: 'text', value: p.key || ''}, direction],
            outputs: [{name: 'result', label: 'label_output'}],
            compute: (v) => ({outputs: {result: vigenere(v.text, v.key, v.direction === 'decrypt')}}),
        };
    }
    if (p.tool === 'frequency') {
        return {
            fields: [text],
            outputs: [{name: 'guess', label: 'label_guess'}],
            keys: ['freq_top', 'freq_shift', 'freq_empty'],
            chart: true,
            compute: (v) => {
                const f = letterFrequencies(v.text);
                if (f.total < 20) {
                    return {outputs: {}, status: {key: 'freq_empty', ok: false}, chart: {text: f.percent, english: ENGLISH_FREQ}};
                }
                const top = f.counts.indexOf(Math.max(...f.counts));
                const shift = guessCaesarShift(v.text);
                return {
                    outputs: {guess: caesar(v.text, -shift)},
                    status: {key: 'freq_shift', a: {top: String.fromCharCode(65 + top), shift}, ok: true},
                    chart: {text: f.percent, english: ENGLISH_FREQ},
                };
            },
        };
    }
    return {
        fields: [text, {name: 'shift', label: 'label_shift', type: 'number', value: p.shift === undefined ? 3 : p.shift},
            direction],
        outputs: [{name: 'result', label: 'label_output'}, {name: 'brute', label: 'label_bruteforce'}],
        compute: (v) => {
            const shift = parseInt(v.shift, 10) || 0;
            return {
                outputs: {
                    result: caesar(v.text, v.direction === 'decrypt' ? -shift : shift),
                    brute: caesarBruteForce(v.text).map((c) => `${c.shift}: ${c.text}`).join('\n'),
                },
            };
        },
    };
};
