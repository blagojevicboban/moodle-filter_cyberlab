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
 * Tests of the steganography library and exercises.
 *
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {inflateSync} from 'node:zlib';
import {cover, capacity, embed, extract, lowBitPlane, lowBitShares, difference, snowHide, snowReveal, showWhitespace}
    from '../../amd/src/lib/stego-lazy.js';
import {PRESETS, expand} from '../../amd/src/presets-lazy.js';
import {describe as forensics} from '../../amd/src/modules/forensics_logs-lazy.js';

const enc = new TextEncoder();
const t = (key) => key;

const run = async(id, override = {}) => {
    const {config} = expand({schema: 'cyberlab-v1', module: PRESETS[id].module, preset: id});
    const d = forensics(config.params);
    const values = Object.fromEntries(d.fields.map((f) => [f.name, f.value]));
    return d.compute({...values, ...override}, t);
};

test('a message hides in the red low bits and comes back, changing no pixel by more than one level', () => {
    const before = cover(3);
    const after = embed(before, enc.encode('FLAG{x}'));
    assert.equal(new TextDecoder().decode(extract(after)), 'FLAG{x}');
    const d = difference(before, after);
    assert.ok(d.largest <= 1 && d.pixels > 0);
    assert.equal(embed(before, new Uint8Array(capacity(before) + 1)), null);
});

test('the low bit plane shows the bits and the shares are percentages', () => {
    const after = embed(cover(3), enc.encode('hello'));
    // The length 5 is 0000000000000101 in 16 bits.
    const expected = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1].map((bit) => bit * 255);
    assert.deepEqual(Array.from(lowBitPlane(after).slice(0, 16)), expected);
    lowBitShares(after).forEach((s) => assert.ok(s >= 0 && s <= 100));
});

test('SNOW hides one byte per line in spaces and tabs and reads it back', () => {
    const hidden = snowHide('one\ntwo\nthree\nfour', enc.encode('hi'));
    assert.equal(hidden.lines, 2);
    assert.equal(new TextDecoder().decode(snowReveal(hidden.text)), 'hi');
    assert.ok(showWhitespace(hidden.text).includes('→'));
    assert.deepEqual(snowHide('one', enc.encode('hi')), {needed: 2});
    assert.equal(snowReveal('plain\ntext'), null);
});

test('a picture the server wrote (PHP, no GD) is read with the same layout', () => {
    const png = readFileSync(new URL('./php-stego.png', import.meta.url));
    const chunks = [];
    for (let at = 8; at < png.length;) {
        const length = png.readUInt32BE(at);
        if (png.toString('latin1', at + 4, at + 8) === 'IDAT') {
            chunks.push(png.subarray(at + 8, at + 8 + length));
        }
        at += 12 + length;
    }
    const rows = inflateSync(Buffer.concat(chunks));
    const [width, height] = [png.readUInt32BE(16), png.readUInt32BE(20)];
    const rgba = new Uint8ClampedArray(width * height * 4);
    for (let y = 0; y < height; y++) {
        for (let x = 0; x < width; x++) {
            for (let c = 0; c < 3; c++) {
                rgba[4 * (y * width + x) + c] = rows[y * (width * 3 + 1) + 1 + 3 * x + c];
            }
            rgba[4 * (y * width + x) + 3] = 255;
        }
    }
    assert.equal(new TextDecoder().decode(extract(rgba)), 'FLAG{658fee9a932bdaea}');
});

test('the exercises: embedding, reading the sample, and the white space', async() => {
    const embedded = await run('stego-lsb');
    assert.equal(embedded.status.key, 'stego_embedded');
    assert.equal(embedded.status.a.bytes, 12);
    assert.ok(embedded.status.a.largest <= 1);
    assert.equal((await run('stego-lsb', {message: ''})).status.key, 'stego_empty');
    assert.equal((await run('stego-lsb', {message: 'x'.repeat(2000)})).status.key, 'stego_too_long');
    const read = await run('stego-extract');
    assert.equal(read.status.key, 'stego_found');
    assert.equal(read.outputs.text, 'FLAG{lsb-sample}');
    assert.equal((await run('stego-extract', {source: 'file', file: null})).status.key, 'stego_noimage');
    const snow = await run('stego-snow');
    assert.equal(snow.status.key, 'snow_hidden');
    const back = await run('stego-snow', {mode: 'reveal', text: snow.outputs.result});
    assert.equal(back.outputs.result, 'noon');
    assert.equal((await run('stego-snow', {message: 'x'.repeat(40)})).status.key, 'snow_short');
});
