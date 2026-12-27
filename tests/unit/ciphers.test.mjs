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
 * Tests of the further classic ciphers and of the cryptanalysis.
 *
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {playfair, playfairPairs, playfairSquare, hill, hillKey, columnar, columnOrder, doubleColumnar, otpLetters, otpXor,
    cribDrag, atbash, affine, inverse26} from '../../amd/src/lib/ciphers-lazy.js';
import {SERBIAN_FREQ, indexOfCoincidence, kasiski, keyLetters, affineBruteForce, columns} from '../../amd/src/lib/cryptanalysis-lazy.js';
import {ENGLISH_FREQ} from '../../amd/src/lib/classic-lazy.js';

const PLAIN = 'THEQUICKBROWNFOXIUMPSOVERTHELAZYDOG';

test('the Playfair square drops repeats and writes J as I', () => {
    assert.equal(playfairSquare('playfair example'), 'PLAYFIREXMBCDGHKNOQSTUVWZ');
    assert.equal(playfairSquare('jj'), 'IABCDEFGHKLMNOPQRSTUVWXYZ');
});

test('Playfair pairs separate equal letters and complete an odd length', () => {
    assert.deepEqual(playfairPairs('balloon'), ['BA', 'LX', 'LO', 'ON']);
    assert.deepEqual(playfairPairs('xx'), ['XQ', 'XQ']);
    assert.deepEqual(playfairPairs('a'), ['AX']);
});

test('Playfair decryption returns the prepared pairs', () => {
    const c = playfair('Hide the gold in the tree stump', 'playfair example');
    assert.equal(playfair(c.text, 'playfair example', true).text, 'HIDETHEGOLDINTHETREXESTUMP');
    assert.equal(playfair('ABC', 'k', true).invalid, true);
});

test('Hill keys are read as letters or numbers and decryption inverts encryption', () => {
    assert.deepEqual(hillKey('HILL'), [7, 8, 11, 11]);
    assert.deepEqual(hillKey('3 3; 2 5'), [3, 3, 2, 5]);
    assert.equal(hillKey('3 3 2'), null);
    assert.equal(hillKey('A 3 2 5'), null);
    const k = hillKey('3 3 2 5');
    assert.equal(hill('help', k).text, 'HIAT');
    assert.equal(hill('HIAT', k, true).text, 'HELP');
    assert.equal(hill('abc', k).text.length, 4);
    assert.equal(hill('ab', [2, 4, 6, 8]).matrix, null);
});

test('columnar transposition: reading order and every length decrypts', () => {
    assert.deepEqual(columnOrder('ZEBRAS'), [4, 2, 1, 3, 5, 0]);
    assert.deepEqual(columnOrder('ABBA'), [0, 3, 1, 2]);
    for (let n = 1; n <= PLAIN.length; n++) {
        const s = PLAIN.slice(0, n);
        assert.equal(columnar(columnar(s, 'ZEBRAS'), 'ZEBRAS', true), s, s);
        const twice = doubleColumnar(s, 'ZEBRAS', 'STRIPE');
        assert.equal(doubleColumnar(twice.text, 'ZEBRAS', 'STRIPE', true).text, s, s);
    }
});

test('the one-time pad over letters and over bytes', () => {
    assert.deepEqual(otpLetters('HELLO', 'XMCKL'), {text: 'EQNVZ', repeated: false});
    assert.deepEqual(otpLetters('EQNVZ', 'XMCKL', true), {text: 'HELLO', repeated: false});
    assert.equal(otpLetters('HELLO', 'AB').repeated, true);
    assert.deepEqual(otpXor('Hi', 'kk'), {text: '23 02', repeated: false});
    assert.equal(otpXor('23 02', 'kk', true).text, 'Hi');
    assert.equal(otpXor(otpXor('Šifra č', 'kljuc').text, 'kljuc', true).text, 'Šifra č');
    assert.equal(otpXor('zz', 'k', true), null);
    assert.equal(otpXor('abc', 'k', true), null);
});

test('crib dragging cancels the key', () => {
    const c1 = otpLetters('ATTACKATDAWN', 'QWERTYUIOPAS').text;
    const c2 = otpLetters('RETREATTONOW', 'QWERTYUIOPAS').text;
    assert.deepEqual(cribDrag(c1, c2, 'attack')[0], {position: 1, fragment: 'RETREA'});
    assert.deepEqual(cribDrag(c1, c2, ''), []);
});

test('Atbash and affine', () => {
    assert.equal(atbash('Abc, xyz!'), 'Zyx, cba!');
    assert.equal(affine('AFFINE CIPHER', 5, 8), 'IHHWVC SWFRCP');
    assert.equal(affine('IHHWVC SWFRCP', 5, 8, true), 'AFFINE CIPHER');
    assert.equal(affine('A', 13, 1), null);
    assert.equal(inverse26(5), 21);
});

test('index of coincidence and Kasiski on small texts', () => {
    assert.equal(indexOfCoincidence('AAAA'), 1);
    assert.equal(indexOfCoincidence('A'), 0);
    const k = kasiski('ABCXXXXXXABC');
    assert.deepEqual(k.repeats.find((r) => r.group === 'ABC').distances, [9]);
    assert.ok(k.factors.some((f) => f.length === 9));
    assert.deepEqual(columns('abcde', 2), ['ACE', 'BD']);
});

test('the frequency tables are percentages and find a Serbian key', () => {
    for (const table of [ENGLISH_FREQ, SERBIAN_FREQ]) {
        assert.equal(table.length, 26);
        assert.ok(Math.abs(table.reduce((a, b) => a + b, 0) - 100) < 0.5);
        assert.ok(table.every((v) => v > 0));
    }
    const plain = 'ucenici u kabinetu za informatiku uce kako se sifruje poruka i zasto kratak kljuc ne stiti podatke ' +
        'napad je dozvoljen samo nad porukama za koje postoji saglasnost vlasnika';
    assert.equal(affineBruteForce(affine(plain, 11, 4), SERBIAN_FREQ, 1)[0].text, plain);
    assert.equal(keyLetters(affine(plain, 1, 7), SERBIAN_FREQ)[0].letter, 'H');
});
