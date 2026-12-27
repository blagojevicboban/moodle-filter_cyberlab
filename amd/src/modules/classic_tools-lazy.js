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
 * Tools of crypto_classic for Playfair, Hill, transpositions, the one-time pad, Atbash, affine and the
 * cryptanalysis of Vigenere.
 *
 * @module     filter_cyberlab/modules/classic_tools-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {vigenere} from '../lib/classic-lazy';
import {playfair, hill, hillKey, columnar, columnarGrid, doubleColumnar, lettersOnly, otpLetters, otpXor, cribDrag,
    atbash, affine} from '../lib/ciphers-lazy';
import {FREQUENCIES, indexOfCoincidence, columns, icByLength, kasiski, keyLetters, affineBruteForce}
    from '../lib/cryptanalysis-lazy';

const DIRECTIONS = [{value: 'encrypt', label: 'dir_encrypt'}, {value: 'decrypt', label: 'dir_decrypt'}];
const LANGUAGES = [{value: 'en', label: 'lang_english'}, {value: 'sr', label: 'lang_serbian'}];
const OTP_MODES = [{value: 'letters', label: 'otp_letters'}, {value: 'xor', label: 'otp_xor'}];

const textField = (p, name = 'text', label = 'label_text') => ({name, label, type: 'textarea', value: p[name] || ''});
const lineField = (p, name, label) => ({name, label, type: 'text', value: p[name] === undefined ? '' : p[name]});
const numberField = (p, name, label, fallback) => ({name, label, type: 'number',
    value: p[name] === undefined ? fallback : p[name]});
const directionField = (p) => ({name: 'direction', label: 'label_direction', type: 'select', options: DIRECTIONS,
    value: p.direction === 'decrypt' ? 'decrypt' : 'encrypt'});
const languageField = (p) => ({name: 'language', label: 'label_language', type: 'select', options: LANGUAGES,
    value: p.language === 'sr' ? 'sr' : 'en'});

const failed = (key) => ({outputs: {}, status: {key, ok: false}});

const matrixText = (m) => `${m[0]} ${m[1]}\n${m[2]} ${m[3]}`;

const playfairTool = (p) => ({
    fields: [textField(p), lineField(p, 'key', 'label_key'), directionField(p)],
    outputs: [{name: 'square', label: 'label_square'}, {name: 'steps', label: 'label_steps'},
        {name: 'result', label: 'label_output'}],
    keys: ['rule_row', 'rule_column', 'rule_rectangle', 'playfair_invalid'],
    compute: (v, t) => {
        const r = playfair(v.text, v.key, v.direction === 'decrypt');
        const square = r.square.match(/.{5}/g).map((row) => Array.from(row).join(' ')).join('\n');
        if (r.invalid) {
            return {outputs: {square}, status: {key: 'playfair_invalid', ok: false}};
        }
        const steps = r.steps.map((s) => `${s.input} -> ${s.output}  ${t('rule_' + s.rule)}`).join('\n');
        return {outputs: {square, steps, result: r.text}};
    },
});

const hillTool = (p) => ({
    fields: [textField(p), lineField(p, 'key', 'label_hillkey'), directionField(p)],
    outputs: [{name: 'matrix', label: 'label_matrix'}, {name: 'result', label: 'label_output'}],
    keys: ['hill_badkey', 'hill_singular', 'hill_ok'],
    compute: (v) => {
        const k = hillKey(v.key);
        if (!k) {
            return failed('hill_badkey');
        }
        const r = hill(v.text, k, v.direction === 'decrypt');
        if (!r.matrix) {
            return {outputs: {matrix: matrixText(k)}, status: {key: 'hill_singular', a: r.det, ok: false}};
        }
        return {outputs: {matrix: matrixText(r.matrix), result: r.text}, status: {key: 'hill_ok', a: r.det, ok: true}};
    },
});

const columnarTool = (p) => ({
    fields: [textField(p), lineField(p, 'key', 'label_keyword'), directionField(p)],
    outputs: [{name: 'grid', label: 'label_grid'}, {name: 'result', label: 'label_output'}],
    keys: ['transposition_shortkey'],
    compute: (v) => {
        if (lettersOnly(v.key).length < 2) {
            return failed('transposition_shortkey');
        }
        const decrypt = v.direction === 'decrypt';
        const result = columnar(v.text, v.key, decrypt);
        return {outputs: {grid: columnarGrid(decrypt ? result : v.text, v.key), result}};
    },
});

const doubleTool = (p) => ({
    fields: [textField(p), lineField(p, 'key', 'label_keyword'), lineField(p, 'key2', 'label_keyword2'), directionField(p)],
    outputs: [{name: 'middle', label: 'label_middle'}, {name: 'result', label: 'label_output'}],
    keys: ['transposition_shortkey'],
    compute: (v) => {
        if (lettersOnly(v.key).length < 2 || lettersOnly(v.key2).length < 2) {
            return failed('transposition_shortkey');
        }
        const r = doubleColumnar(v.text, v.key, v.key2, v.direction === 'decrypt');
        return {outputs: {middle: r.middle, result: r.text}};
    },
});

const otpTool = (p) => ({
    fields: [textField(p), lineField(p, 'key', 'label_key'),
        {name: 'otpmode', label: 'label_otpmode', type: 'select', options: OTP_MODES,
            value: p.otpmode === 'xor' ? 'xor' : 'letters'},
        directionField(p)],
    outputs: [{name: 'result', label: 'label_output'}],
    keys: ['otp_short', 'otp_good', 'otp_badhex'],
    compute: (v) => {
        const apply = v.otpmode === 'xor' ? otpXor : otpLetters;
        const r = apply(v.text, v.key, v.direction === 'decrypt');
        if (!r) {
            return failed('otp_badhex');
        }
        return {outputs: {result: r.text}, status: {key: r.repeated ? 'otp_short' : 'otp_good', ok: !r.repeated}};
    },
});

const reuseTool = (p) => ({
    fields: [textField(p, 'c1', 'label_cipher1'), textField(p, 'c2', 'label_cipher2'), lineField(p, 'crib', 'label_crib'),
        languageField(p)],
    outputs: [{name: 'drag', label: 'label_drag'}],
    keys: ['reuse_hint', 'reuse_found'],
    compute: (v) => {
        const found = cribDrag(v.c1, v.c2, v.crib);
        if (!found.length) {
            return failed('reuse_hint');
        }
        const lines = found.map((f) => `${String(f.position).padStart(3)}  ${f.fragment}`);
        return {outputs: {drag: lines.join('\n')}, status: {key: 'reuse_found', a: found.length, ok: true}};
    },
});

const atbashTool = (p) => ({
    fields: [textField(p)],
    outputs: [{name: 'result', label: 'label_output'}],
    compute: (v) => ({outputs: {result: atbash(v.text)}}),
});

const affineTool = (p) => ({
    fields: [textField(p), numberField(p, 'a', 'label_affine_a', 5), numberField(p, 'b', 'label_affine_b', 8), directionField(p),
        languageField(p)],
    outputs: [{name: 'result', label: 'label_output'}, {name: 'brute', label: 'label_affine_best'}],
    keys: ['affine_bad_a'],
    compute: (v) => {
        const brute = lettersOnly(v.text) ? affineBruteForce(v.text, FREQUENCIES[v.language] || FREQUENCIES.en)
            .map((c) => `a=${c.a} b=${c.b}: ${c.text}`).join('\n') : '';
        const result = affine(v.text, parseInt(v.a, 10) || 0, parseInt(v.b, 10) || 0, v.direction === 'decrypt');
        if (result === null) {
            return {outputs: {brute}, status: {key: 'affine_bad_a', ok: false}};
        }
        return {outputs: {result, brute}};
    },
});

/** Fewest letters for which the statistics of the Vigenere analysis mean anything. */
const MIN_LETTERS = 60;

const breakTool = (p) => ({
    fields: [textField(p), languageField(p), numberField(p, 'length', 'label_keylength', 1), lineField(p, 'key', 'label_yourkey')],
    outputs: [{name: 'kasiski', label: 'label_kasiski'}, {name: 'ic', label: 'label_ic'}, {name: 'columns', label: 'label_columns'},
        {name: 'result', label: 'label_output'}],
    keys: ['break_short', 'break_length', 'break_status', 'kasiski_none', 'kasiski_factors', 'break_column'],
    compute: (v, t) => {
        if (lettersOnly(v.text).length < MIN_LETTERS) {
            return failed('break_short');
        }
        const k = kasiski(v.text);
        const repeats = k.repeats.slice(0, 8).map((r) => `${r.group}: ${r.distances.join(', ')}`);
        const factors = k.factors.slice(0, 5).map((f) => `${f.length} (${f.count})`).join(', ');
        const outputs = {
            kasiski: repeats.length ? [...repeats, t('kasiski_factors', factors)].join('\n') : t('kasiski_none'),
            ic: icByLength(v.text).map((r) => `${String(r.length).padStart(2)}  ${r.ic.toFixed(4)}`).join('\n'),
        };
        const length = Number(v.length);
        if (!Number.isInteger(length) || length < 1 || length > 20) {
            return {outputs, status: {key: 'break_length', ok: false}};
        }
        const table = FREQUENCIES[v.language] || FREQUENCIES.en;
        outputs.columns = columns(v.text, length).map((column, i) => t('break_column',
            {n: i + 1, letters: keyLetters(column, table).map((c) => c.letter).join(' ')})).join('\n');
        const key = lettersOnly(v.key);
        outputs.result = key ? vigenere(v.text, key, true) : '';
        const ic = key ? indexOfCoincidence(outputs.result) : 0;
        return {outputs, status: key ? {key: 'break_status', a: {key, ic: ic.toFixed(4)}, ok: true} : null};
    },
});

/** The tools, by the tool name of the scenario. */
export const TOOLS = {
    'playfair': playfairTool,
    'hill': hillTool,
    'columnar': columnarTool,
    'double_columnar': doubleTool,
    'otp': otpTool,
    'otp_reuse': reuseTool,
    'atbash': atbashTool,
    'affine': affineTool,
    'vigenere_break': breakTool,
};
