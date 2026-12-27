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
 * Tests of the classic ciphers.
 *
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {caesar, caesarBruteForce, vigenere, letterFrequencies, guessCaesarShift} from '../../amd/src/lib/classic-lazy.js';

const PLAIN = 'the quick brown fox jumps over the lazy dog and runs away from the farm';

test('caesar shifts letters, keeps case and other characters', () => {
    assert.equal(caesar('Hello, World! 1', 3), 'Khoor, Zruog! 1');
    assert.equal(caesar('Khoor', -3), 'Hello');
    assert.equal(caesar('xyz', 3), 'abc');
    assert.equal(caesar('abc', 26), 'abc');
    assert.equal(caesar('abc', -27), 'zab');
});

test('brute force lists 25 candidates and one is the plain text', () => {
    const list = caesarBruteForce(caesar(PLAIN, 11));
    assert.equal(list.length, 25);
    assert.equal(list.find((c) => c.shift === 11).text, PLAIN);
});

test('vigenere matches the textbook example and decrypts back', () => {
    assert.equal(vigenere('ATTACKATDAWN', 'LEMON'), 'LXFOPVEFRNHR');
    assert.equal(vigenere('LXFOPVEFRNHR', 'LEMON', true), 'ATTACKATDAWN');
    assert.equal(vigenere('Attack at dawn!', 'Lemon'), 'Lxfopv ef rnhr!');
    assert.equal(vigenere('abc', '123'), 'abc');
});

test('letter frequencies ignore case and non letters', () => {
    const f = letterFrequencies('Aab! 1');
    assert.equal(f.total, 3);
    assert.equal(f.counts[0], 2);
    assert.ok(Math.abs(f.percent[1] - 100 / 3) < 1e-9);
    assert.equal(letterFrequencies('').total, 0);
});

test('frequency analysis finds the Caesar shift of English text', () => {
    for (const shift of [1, 7, 13, 25]) {
        assert.equal(guessCaesarShift(caesar(PLAIN, shift)), shift);
    }
});
