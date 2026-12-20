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
 * AES tools: one round step by step, the modes ECB and CBC with padding, and a picture encrypted in both modes.
 *
 * @module     filter_cyberlab/modules/aes_tools-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {BLOCK, roundKeys, encryptBlock, encryptBlocks, pad} from '../lib/aes-lazy';
import {utf8, hex, fromHex, toBase64, sha} from '../lib/bytes-lazy';
import {textField, lineField, numberField, selectField, output, picture, failed} from './fields-lazy';

const SIZES = [['128', 'aes_128'], ['192', 'aes_192'], ['256', 'aes_256']];
const MODES = [['ecb', 'aes_ecb'], ['cbc', 'aes_cbc']];
const STEPS = ['input', 'subbytes', 'shiftrows', 'mixcolumns', 'addroundkey'];

/**
 * A state of 16 bytes as the 4 x 4 square: it is filled column by column.
 *
 * @param {Uint8Array} state
 * @returns {string}
 */
const square = (state) => [0, 1, 2, 3].map((r) => hex(Uint8Array.of(state[r], state[r + 4], state[r + 8], state[r + 12]), ' '))
    .join('\n');

const blocks = (bytes) => Array.from({length: bytes.length / BLOCK}, (v, i) => hex(bytes.slice(i * BLOCK, (i + 1) * BLOCK), ' '));

/**
 * The key of the tools that take a pass phrase: the start of its SHA-256.
 *
 * @param {string} phrase
 * @param {number} bits 128, 192 or 256
 * @returns {Promise<Uint8Array>}
 */
const keyFromPhrase = async(phrase, bits) => fromHex(await sha('SHA-256', utf8(phrase))).slice(0, bits / 8);

const roundTool = (p) => ({
    fields: [lineField(p, 'block', 'label_block'), lineField(p, 'key', 'label_hexkey'), numberField(p, 'round', 'label_round', 1)],
    outputs: [output('roundkey', 'label_roundkey'), output('states', 'label_states'), output('result', 'label_ciphertext')],
    keys: ['aes_badhex', 'aes_badround', 'aes_rounds', ...STEPS.map((s) => 'aes_step_' + s)],
    compute: (v, t) => {
        const block = fromHex(v.block);
        const key = fromHex(v.key);
        if (!block || block.length !== BLOCK || !key || ![16, 24, 32].includes(key.length)) {
            return failed('aes_badhex');
        }
        const keys = roundKeys(key);
        const rounds = keys.length - 1;
        const round = Number(v.round);
        if (!Number.isInteger(round) || round < 0 || round > rounds) {
            return failed('aes_badround', rounds);
        }
        const states = [];
        let before = block;
        const result = encryptBlock(block, keys, (r, step, state) => {
            if (r === round) {
                if (!states.length && r > 0) {
                    states.push(`${t('aes_step_input')}\n${square(before)}`);
                }
                states.push(`${t('aes_step_' + step)}\n${square(state)}`);
            }
            before = state;
        });
        return {outputs: {roundkey: square(keys[round]), states: states.join('\n\n'), result: hex(result, ' ')},
            status: {key: 'aes_rounds', a: rounds, ok: true}};
    },
});

const modesTool = (p) => ({
    fields: [textField(p, 'text', 'label_text'), lineField(p, 'key', 'label_phrase'),
        selectField(p, 'size', 'label_keysize', SIZES), selectField(p, 'mode', 'label_mode', MODES),
        lineField(p, 'iv', 'label_iv')],
    outputs: [output('keyhex', 'label_hexkey'), output('plain', 'label_padded'), output('cipher', 'label_cipherblocks'),
        output('base64', 'label_base64')],
    keys: ['aes_badiv', 'aes_repeats', 'aes_norepeats'],
    compute: async(v) => {
        const iv = v.mode === 'cbc' ? fromHex(v.iv) : null;
        if (v.mode === 'cbc' && (!iv || iv.length !== BLOCK)) {
            return failed('aes_badiv');
        }
        const key = await keyFromPhrase(v.key, Number(v.size));
        const data = utf8(v.text);
        const padded = pad(data);
        const start = Date.now();
        const cipher = encryptBlocks(padded, key, iv);
        const ms = Date.now() - start;
        const lines = blocks(cipher);
        const repeated = lines.length - new Set(lines).size;
        return {
            outputs: {keyhex: hex(key), plain: blocks(padded).join('\n'), cipher: lines.join('\n'), base64: toBase64(cipher)},
            status: {key: repeated ? 'aes_repeats' : 'aes_norepeats', a: {plain: data.length, cipher: cipher.length, ms, repeated},
                ok: !repeated},
        };
    },
});

/** Side of the drawn picture in pixels (one byte each). */
export const PICTURE_SIZE = 96;

const inEllipse = (x, y, cx, cy, rx, ry) => ((x - cx) / rx) ** 2 + ((y - cy) / ry) ** 2 <= 1;

// Shapes of the penguin, the topmost first: [grey value, centre x, centre y, radius x, radius y].
const SHAPES = [
    [20, 41, 24, 3, 3], [20, 55, 24, 3, 3], [255, 41, 24, 6, 6], [255, 55, 24, 6, 6], [150, 48, 34, 9, 4],
    [150, 36, 88, 11, 4], [150, 60, 88, 11, 4], [225, 48, 62, 19, 24], [20, 48, 28, 20, 20], [20, 48, 57, 28, 33],
    [20, 20, 56, 6, 22], [20, 76, 56, 6, 22],
];

/**
 * The grey picture of a penguin: large areas of one colour, which ECB leaves visible.
 *
 * @returns {Uint8Array} PICTURE_SIZE * PICTURE_SIZE bytes
 */
export const penguin = () => Uint8Array.from({length: PICTURE_SIZE * PICTURE_SIZE}, (v, i) => {
    const shape = SHAPES.find((s) => inEllipse(i % PICTURE_SIZE, Math.floor(i / PICTURE_SIZE), s[1], s[2], s[3], s[4]));
    return shape ? shape[0] : 180;
});

/**
 * Decode an uploaded picture to greyscale pixels of PICTURE_SIZE x PICTURE_SIZE.
 *
 * @param {Uint8Array} bytes file bytes
 * @returns {Promise<Uint8Array|null>}
 */
const imageToGrey = async(bytes) => {
    try {
        const bitmap = await createImageBitmap(new Blob([bytes]));
        const canvas = document.createElement('canvas');
        canvas.width = PICTURE_SIZE;
        canvas.height = PICTURE_SIZE;
        const ctx = canvas.getContext('2d', {willReadFrequently: true});
        ctx.drawImage(bitmap, 0, 0, PICTURE_SIZE, PICTURE_SIZE);
        const rgba = ctx.getImageData(0, 0, PICTURE_SIZE, PICTURE_SIZE).data;
        const grey = new Uint8Array(PICTURE_SIZE * PICTURE_SIZE);
        for (let i = 0; i < grey.length; i++) {
            const o = i * 4;
            grey[i] = Math.round(0.299 * rgba[o] + 0.587 * rgba[o + 1] + 0.114 * rgba[o + 2]);
        }
        return grey;
    } catch (e) {
        return null;
    }
};

const penguinTool = (p) => ({
    fields: [lineField(p, 'key', 'label_phrase'), selectField(p, 'mode', 'label_mode', MODES),
        {name: 'file', label: 'label_file', type: 'file'}],
    outputs: [picture('original', 'label_original'), picture('encrypted', 'label_encrypted')],
    keys: ['penguin_blocks', 'stego_badimage'],
    compute: async(v) => {
        const plain = v.file ? await imageToGrey(v.file) : penguin();
        if (!plain) {
            return failed('stego_badimage');
        }
        const key = await keyFromPhrase(v.key, 128);
        const cipher = encryptBlocks(plain, key, v.mode === 'cbc' ? key : null);
        const size = {width: PICTURE_SIZE, height: PICTURE_SIZE};
        const total = cipher.length / BLOCK;
        const different = new Set(blocks(cipher)).size;
        return {outputs: {original: {...size, pixels: plain}, encrypted: {...size, pixels: cipher}},
            status: {key: 'penguin_blocks', a: {different, total}, ok: different === total}};
    },
});

/** The tools, by the tool name of the scenario. */
export const TOOLS = {'aes_round': roundTool, 'aes_modes': modesTool, 'aes_penguin': penguinTool};
