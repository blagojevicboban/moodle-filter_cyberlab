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
 * Tools for stream ciphers (RC4 and a reused keystream), hashes, the check of a downloaded file and Base64.
 *
 * @module     filter_cyberlab/modules/stream_tools-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {utf8, hex, xor, toBase64, fromBase64, md5, sha, rc4} from '../lib/bytes-lazy';
import {textField, lineField, selectField, output, failed} from './fields-lazy';

/** Longest RC4 table that is shown. */
const SHOWN = 32;

const decode = (bytes) => new TextDecoder().decode(bytes);
const printable = (bytes) => Array.from(bytes, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : '.')).join('');

const rc4Tool = (p) => ({
    fields: [lineField(p, 'key', 'label_key'), textField(p, 'text', 'label_text')],
    outputs: [output('state', 'label_state'), output('table', 'label_keystream'), output('cipher', 'label_ciphertext')],
    keys: ['rc4_nokey', 'rc4_broken'],
    compute: (v) => {
        const key = utf8(v.key);
        if (!key.length || key.length > 256) {
            return failed('rc4_nokey');
        }
        const data = utf8(v.text);
        const r = rc4(key, data);
        const table = r.steps.slice(0, SHOWN).map((s, n) => [n + 1, s.i, s.j].map((x) => String(x).padStart(3)).join(' ') +
            `   ${hex(data.slice(n, n + 1))} ^ ${hex(Uint8Array.of(s.k))} = ${hex(r.output.slice(n, n + 1))}`);
        return {outputs: {state: r.state.slice(0, 16).join(' '), table: table.join('\n'), cipher: hex(r.output, ' ')},
            status: {key: 'rc4_broken', ok: false}};
    },
});

const reuseTool = (p) => ({
    fields: [textField(p, 'first', 'label_message_a'), textField(p, 'second', 'label_message_b'), lineField(p, 'key', 'label_key'),
        lineField(p, 'crib', 'label_crib')],
    outputs: [output('c1', 'label_cipher1'), output('c2', 'label_cipher2'), output('both', 'label_cipherxor'),
        output('drag', 'label_drag')],
    keys: ['rc4_nokey', 'stream_cancels'],
    compute: (v) => {
        const key = utf8(v.key);
        if (!key.length || key.length > 256) {
            return failed('rc4_nokey');
        }
        const [c1, c2] = [v.first, v.second].map((text) => rc4(key, utf8(text)).output);
        const both = xor(c1, c2);
        const crib = utf8(v.crib);
        const drag = [];
        for (let at = 0; crib.length && at + crib.length <= both.length; at++) {
            drag.push(`${String(at + 1).padStart(3)}  ${printable(xor(both.slice(at), crib))}`);
        }
        return {outputs: {c1: hex(c1, ' '), c2: hex(c2, ' '), both: hex(both, ' '), drag: drag.join('\n')},
            status: {key: 'stream_cancels', ok: false}};
    },
});

const hashTool = (p) => ({
    fields: [textField(p, 'text', 'label_text')],
    outputs: [output('md5', 'label_md5'), output('sha1', 'label_sha1'), output('sha256', 'label_sha256'),
        output('sha512', 'label_sha512')],
    keys: ['hash_broken'],
    compute: async(v) => {
        const data = utf8(v.text);
        return {outputs: {md5: md5(data), sha1: await sha('SHA-1', data), sha256: await sha('SHA-256', data),
            sha512: await sha('SHA-512', data)}, status: {key: 'hash_broken', ok: false}};
    },
});

/** The sample "download" of the file check; the tampered copy differs in one byte. */
export const SAMPLE_FILE = 'SchoolEditor 2.1 installer\ncopy files to /opt/schooleditor\nupdate server: updates.school.example\n';
const TAMPERED_FILE = SAMPLE_FILE.replace('updates.school.example', 'updates.schoo1.example');

/** SHA-256 of SAMPLE_FILE, as the download page publishes it. */
export const SAMPLE_HASH = '4af0deda45a2d352b58cb513cb822093a06ffa75c634d5c7454e589ad552a0ac';

const SOURCES = [['original', 'file_original'], ['tampered', 'file_tampered'], ['own', 'file_own']];

const fileTool = (p) => ({
    fields: [selectField(p, 'source', 'label_source', SOURCES), {name: 'file', label: 'label_file', type: 'file'},
        lineField(p, 'published', 'label_published', SAMPLE_HASH)],
    outputs: [output('content', 'label_content'), output('hash', 'label_computed')],
    keys: ['file_none', 'file_match', 'file_differs'],
    compute: async(v) => {
        let data = null;
        if (v.source === 'own') {
            data = v.file || null;
        } else {
            data = utf8(v.source === 'tampered' ? TAMPERED_FILE : SAMPLE_FILE);
        }
        if (!data) {
            return failed('file_none');
        }
        const hash = await sha('SHA-256', data);
        const same = hash === String(v.published).trim().toLowerCase();
        return {outputs: {content: v.source === 'own' ? '' : decode(data), hash},
            status: {key: same ? 'file_match' : 'file_differs', ok: same}};
    },
});

const base64Tool = (p) => ({
    fields: [textField(p, 'text', 'label_text'),
        selectField(p, 'direction', 'label_direction', [['encode', 'dir_encode'], ['decode', 'dir_decode']])],
    outputs: [output('bytes', 'label_bytes'), output('result', 'label_output')],
    keys: ['base64_bad', 'base64_note'],
    compute: (v) => {
        const data = v.direction === 'decode' ? fromBase64(v.text) : utf8(v.text);
        if (!data) {
            return failed('base64_bad');
        }
        return {outputs: {bytes: hex(data, ' '), result: v.direction === 'decode' ? decode(data) : toBase64(data)},
            status: {key: 'base64_note', ok: true}};
    },
});

/** The tools, by the tool name of the scenario. */
export const TOOLS = {'rc4': rc4Tool, 'stream_reuse': reuseTool, 'hashes': hashTool, 'file_check': fileTool, 'base64': base64Tool};
