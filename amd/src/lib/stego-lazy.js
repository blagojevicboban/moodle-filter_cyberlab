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
 * Steganography: a message in the least significant bits of a picture, and in the white space at the ends of lines.
 *
 * The picture layout is the one qtype_cyberlab writes: pixels in row order, the red value of each carries one bit; the
 * first 16 bits are the length of the message in bytes (big endian), then the message, each byte from its high bit.
 *
 * @module     filter_cyberlab/lib/stego-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

/* eslint-disable no-bitwise */

/** Size of the cover picture of the exercise. */
export const COVER_WIDTH = 96;
export const COVER_HEIGHT = 64;

/**
 * A smooth gradient with a little noise, RGBA, the same for the same seed.
 *
 * @param {number} seed
 * @returns {Uint8ClampedArray}
 */
export const cover = (seed = 1) => {
    let state = (seed >>> 0) || 1;
    const next = () => {
        state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
        return state >>> 16;
    };
    const c1 = [next() % 160 + 40, next() % 160 + 40, next() % 160 + 40];
    const c2 = [next() % 160 + 40, next() % 160 + 40, next() % 160 + 40];
    const out = new Uint8ClampedArray(COVER_WIDTH * COVER_HEIGHT * 4);
    for (let y = 0; y < COVER_HEIGHT; y++) {
        for (let x = 0; x < COVER_WIDTH; x++) {
            const mix = (x / (COVER_WIDTH - 1) + y / (COVER_HEIGHT - 1)) / 2;
            const at = 4 * (y * COVER_WIDTH + x);
            for (let c = 0; c < 3; c++) {
                out[at + c] = Math.round(c1[c] + (c2[c] - c1[c]) * mix) + (next() % 9) - 4;
            }
            out[at + 3] = 255;
        }
    }
    return out;
};

/**
 * Number of message bytes a picture can hold.
 *
 * @param {ArrayLike<number>} rgba
 * @returns {number}
 */
export const capacity = (rgba) => Math.max(0, Math.min(0xffff, Math.floor((rgba.length / 4 - 16) / 8)));

/**
 * Hide bytes in the low bits of the red channel.
 *
 * @param {Uint8ClampedArray} rgba
 * @param {Uint8Array} message
 * @returns {Uint8ClampedArray|null} a new picture, null when the message does not fit
 */
export const embed = (rgba, message) => {
    if (message.length > capacity(rgba)) {
        return null;
    }
    const out = Uint8ClampedArray.from(rgba);
    const bits = [];
    for (let i = 15; i >= 0; i--) {
        bits.push((message.length >> i) & 1);
    }
    message.forEach((byte) => {
        for (let i = 7; i >= 0; i--) {
            bits.push((byte >> i) & 1);
        }
    });
    bits.forEach((bit, i) => {
        out[4 * i] = (out[4 * i] & 0xfe) | bit;
    });
    return out;
};

/**
 * Read bytes hidden by embed().
 *
 * @param {ArrayLike<number>} rgba
 * @returns {Uint8Array|null} null when the length field is impossible
 */
export const extract = (rgba) => {
    const pixels = Math.floor(rgba.length / 4);
    let length = 0;
    for (let i = 0; i < 16 && i < pixels; i++) {
        length = (length << 1) | (rgba[4 * i] & 1);
    }
    if (length === 0 || 16 + 8 * length > pixels) {
        return null;
    }
    const out = new Uint8Array(length);
    for (let b = 0; b < length; b++) {
        for (let i = 0; i < 8; i++) {
            out[b] = (out[b] << 1) | (rgba[4 * (16 + 8 * b + i)] & 1);
        }
    }
    return out;
};

/**
 * The low bit of one channel as a black and white picture: white where the bit is one.
 *
 * @param {ArrayLike<number>} rgba
 * @param {number} channel 0 red, 1 green, 2 blue
 * @returns {Uint8Array} one grey value a pixel
 */
export const lowBitPlane = (rgba, channel = 0) => {
    const out = new Uint8Array(Math.floor(rgba.length / 4));
    for (let i = 0; i < out.length; i++) {
        out[i] = (rgba[4 * i + channel] & 1) * 255;
    }
    return out;
};

/**
 * Share of ones in the low bit of each channel, in percent: close to 50 where the bits carry noise or a message.
 *
 * @param {ArrayLike<number>} rgba
 * @returns {number[]} red, green, blue
 */
export const lowBitShares = (rgba) => [0, 1, 2].map((c) => {
    const plane = lowBitPlane(rgba, c);
    return plane.length ? (plane.reduce((sum, v) => sum + v, 0) * 100) / (255 * plane.length) : 0;
});

/**
 * How many pixels differ in any channel, and the largest difference.
 *
 * @param {ArrayLike<number>} a
 * @param {ArrayLike<number>} b
 * @returns {{pixels: number, largest: number}}
 */
export const difference = (a, b) => {
    let pixels = 0;
    let largest = 0;
    for (let i = 0; i < a.length; i += 4) {
        let d = 0;
        for (let c = 0; c < 3; c++) {
            d = Math.max(d, Math.abs(a[i + c] - b[i + c]));
        }
        pixels += d > 0 ? 1 : 0;
        largest = Math.max(largest, d);
    }
    return {pixels, largest};
};

/** Whitespace of a bit: a space for 0 and a tab for 1, eight of them at the end of a line carry one byte. */
const SPACE = ' ';
const TAB = '\t';

/**
 * Hide a message in the white space at the ends of lines, one byte a line (a space for 0, a tab for 1).
 *
 * @param {string} text the visible text
 * @param {Uint8Array} message
 * @returns {{text: string, lines: number}|{needed: number}} the text with the message, or the number of lines needed
 */
export const snowHide = (text, message) => {
    const lines = String(text).split('\n').map((l) => l.replace(/[ \t]+$/, ''));
    while (lines.length > 1 && lines[lines.length - 1] === '') {
        lines.pop();
    }
    if (message.length > lines.length) {
        return {needed: message.length};
    }
    message.forEach((byte, i) => {
        let tail = '';
        for (let bit = 7; bit >= 0; bit--) {
            tail += (byte >> bit) & 1 ? TAB : SPACE;
        }
        lines[i] += tail;
    });
    return {text: lines.join('\n'), lines: message.length};
};

/**
 * Read a message hidden by snowHide: the first lines that end in eight spaces or tabs.
 *
 * @param {string} text
 * @returns {Uint8Array|null} null when no line carries a byte
 */
export const snowReveal = (text) => {
    const bytes = [];
    for (const line of String(text).replace(/\r/g, '').split('\n')) {
        const m = (/[ \t]{8}$/).exec(line);
        if (!m) {
            break;
        }
        bytes.push(Array.from(m[0]).reduce((byte, ch) => (byte << 1) | (ch === TAB ? 1 : 0), 0));
    }
    return bytes.length ? Uint8Array.from(bytes) : null;
};

/**
 * Show white space so it can be seen: a dot for a space, an arrow for a tab.
 *
 * @param {string} text
 * @returns {string}
 */
export const showWhitespace = (text) => String(text).replace(/ /g, '·').replace(/\t/g, '→');
