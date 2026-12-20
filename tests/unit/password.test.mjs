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
 * Tests of the password laboratory logic.
 *
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {
    poolSize, entropyBits, crackSeconds, humanDuration, saltedHash, buildTable, COMMON_PASSWORDS,
} from '../../amd/src/lib/password-lazy.js';

test('pool size follows the kinds of characters', () => {
    assert.equal(poolSize('abc'), 26);
    assert.equal(poolSize('abC1'), 62);
    assert.equal(poolSize('abC1!'), 95);
    assert.equal(poolSize(''), 0);
});

test('entropy is length times log2 of the pool', () => {
    assert.ok(Math.abs(entropyBits('abcdefgh') - 8 * Math.log2(26)) < 1e-9);
    assert.equal(entropyBits(''), 0);
});

test('crack time and its units', () => {
    assert.equal(crackSeconds(11, 1), 1024 / 1);
    assert.deepEqual(humanDuration(30), {value: 30, unit: 'second'});
    assert.equal(humanDuration(7200).unit, 'hour');
    assert.equal(humanDuration(86400 * 400).unit, 'year');
    assert.equal(humanDuration(1e15).unit, 'centuries');
});

test('a salt changes the hash, the same salt repeats it', async() => {
    const plain = await saltedHash('password');
    assert.equal(plain, '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8');
    const a = await saltedHash('password', 'x1');
    assert.notEqual(a, plain);
    assert.equal(a, await saltedHash('password', 'x1'));
});

test('a rainbow table cracks an unsalted hash but not a salted one', async() => {
    const table = await buildTable(COMMON_PASSWORDS);
    assert.equal(table.get(await saltedHash('dragon')), 'dragon');
    assert.equal(table.get(await saltedHash('dragon', 'k9Zq')), undefined);
});
