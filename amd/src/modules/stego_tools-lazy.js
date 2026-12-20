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
 * Steganography tools: a message in the low bits of a picture, reading one, and a message in the white space of a text.
 * Everything happens in the browser; a chosen picture is never sent anywhere.
 *
 * @module     filter_cyberlab/modules/stego_tools-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {
    COVER_WIDTH, COVER_HEIGHT, cover, capacity, embed, extract, lowBitPlane, lowBitShares, difference, snowHide, snowReveal,
    showWhitespace,
} from '../lib/stego-lazy';
import {utf8} from '../lib/bytes-lazy';
import {textField, lineField, selectField, output, failed} from './fields-lazy';

/** Largest picture the reading tools accept, in pixels on a side. */
const MAX_SIDE = 1024;

const SOURCES = [['sample', 'stego_source_sample'], ['page', 'stego_source_page'], ['file', 'stego_source_file']];

/**
 * A colour picture output.
 *
 * @param {number} width
 * @param {number} height
 * @param {Uint8ClampedArray} rgba
 * @returns {Object}
 */
const colour = (width, height, rgba) => ({width, height, pixels: rgba, rgba: true});

/**
 * A black and white picture output.
 *
 * @param {number} width
 * @param {number} height
 * @param {Uint8Array} pixels grey values
 * @returns {Object}
 */
const grey = (width, height, pixels) => ({width, height, pixels});

/**
 * Pixels of a picture the browser can decode.
 *
 * @param {Uint8Array|HTMLImageElement} source file bytes or an image of the page
 * @returns {Promise<{width: number, height: number, data: Uint8ClampedArray}|null>}
 */
const decode = async(source) => {
    try {
        const bitmap = await createImageBitmap(source instanceof Uint8Array ? new Blob([source]) : source);
        if (bitmap.width > MAX_SIDE || bitmap.height > MAX_SIDE) {
            return null;
        }
        const canvas = document.createElement('canvas');
        canvas.width = bitmap.width;
        canvas.height = bitmap.height;
        const context = canvas.getContext('2d', {willReadFrequently: true});
        context.drawImage(bitmap, 0, 0);
        return {width: bitmap.width, height: bitmap.height, data: context.getImageData(0, 0, bitmap.width, bitmap.height).data};
    } catch (e) {
        return null;
    }
};

/**
 * The text of bytes if they read as text, with the unreadable ones shown as dots.
 *
 * @param {Uint8Array} bytes
 * @returns {string}
 */
const readable = (bytes) => Array.from(bytes, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : '·')).join('');

const embedTool = (p) => ({
    fields: [lineField(p, 'message', 'label_stego_message', 'meet at noon')],
    outputs: [{name: 'before', label: 'label_stego_cover', picture: true},
        {name: 'after', label: 'label_stego_result', picture: true},
        {name: 'plane', label: 'label_stego_plane', picture: true}, output('shares', 'label_stego_shares')],
    keys: ['stego_embedded', 'stego_too_long', 'stego_empty'],
    compute: (v) => {
        const message = utf8(v.message);
        if (message.length === 0) {
            return failed('stego_empty');
        }
        const before = cover(Number(p.seed) || 7);
        const after = embed(before, message);
        if (after === null) {
            return failed('stego_too_long', capacity(before));
        }
        const d = difference(before, after);
        const shares = lowBitShares(after).map((s) => s.toFixed(1)).join(' / ');
        return {
            outputs: {before: colour(COVER_WIDTH, COVER_HEIGHT, before), after: colour(COVER_WIDTH, COVER_HEIGHT, after),
                plane: grey(COVER_WIDTH, COVER_HEIGHT, lowBitPlane(after)), shares},
            status: {key: 'stego_embedded', a: {bytes: message.length, pixels: d.pixels, largest: d.largest}, ok: true},
        };
    },
});

const extractTool = (p) => ({
    fields: [selectField(p, 'source', 'label_stego_source', SOURCES), {name: 'file', label: 'label_stego_file', type: 'file'}],
    outputs: [{name: 'plane', label: 'label_stego_plane', picture: true}, output('text', 'label_stego_text'),
        output('shares', 'label_stego_shares')],
    keys: ['stego_found', 'stego_none', 'stego_noimage', 'stego_badimage'],
    compute: async(v) => {
        let image = null;
        if (v.source === 'file') {
            image = v.file ? await decode(v.file) : false;
        } else if (v.source === 'page') {
            const img = document.querySelector('img.cyberlab-stego');
            image = img ? await decode(img) : false;
        } else {
            const sample = embed(cover(Number(p.seed) || 11), utf8(p.secret || 'FLAG{lsb-sample}'));
            image = {width: COVER_WIDTH, height: COVER_HEIGHT, data: sample};
        }
        if (image === false) {
            return failed('stego_noimage');
        }
        if (image === null) {
            return failed('stego_badimage');
        }
        const bytes = extract(image.data);
        const shares = lowBitShares(image.data).map((s) => s.toFixed(1)).join(' / ');
        const outputs = {plane: grey(image.width, image.height, lowBitPlane(image.data)), shares,
            text: bytes ? readable(bytes) : ''};
        return {outputs, status: bytes ? {key: 'stego_found', a: bytes.length, ok: true} : {key: 'stego_none', ok: false}};
    },
});

const SNOW_TEXT = ['Dear colleagues,', 'the meeting is moved to Friday.', 'Please bring the signed forms.',
    'The room is unchanged.', 'Coffee will be served.', 'Thank you,', 'The office',
    'See you there.', 'Regards.', 'Bye.', 'P.S. Parking is free.'].join('\n');

const MODES = [['hide', 'snow_hide'], ['reveal', 'snow_reveal']];

const snowTool = (p) => ({
    fields: [selectField(p, 'mode', 'label_snow_mode', MODES), textField(p, 'text', 'label_snow_text', SNOW_TEXT),
        lineField(p, 'message', 'label_stego_message', 'noon')],
    outputs: [output('result', 'label_snow_result'), output('visible', 'label_snow_visible')],
    keys: ['snow_hidden', 'snow_revealed', 'snow_nothing', 'snow_short', 'stego_empty'],
    compute: (v) => {
        if (v.mode === 'reveal') {
            const bytes = snowReveal(v.text);
            return {outputs: {visible: showWhitespace(v.text), result: bytes ? readable(bytes) : ''},
                status: bytes ? {key: 'snow_revealed', a: bytes.length, ok: true} : {key: 'snow_nothing', ok: false}};
        }
        const message = utf8(v.message);
        if (message.length === 0) {
            return failed('stego_empty');
        }
        const hidden = snowHide(v.text, message);
        if (hidden.needed) {
            return failed('snow_short', hidden.needed);
        }
        return {outputs: {result: hidden.text, visible: showWhitespace(hidden.text)},
            status: {key: 'snow_hidden', a: hidden.lines, ok: true}};
    },
});

/** The tools, by the tool name of the scenario. */
export const TOOLS = {'stego_embed': embedTool, 'stego_extract': extractTool, 'stego_snow': snowTool};
