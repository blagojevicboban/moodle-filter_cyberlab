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
 * Tests of the class view, follow the teacher and the reader's copy without a browser (workstate.js).
 *
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {
    BACKOFF, FOLLOW_POLL, POLL, anonymizer, barParts, countByStatus, filterCopies, newerCopy, nextDelay, parseState,
    sameState, stateText, workKey,
} from '../../amd/src/workstate-lazy.js';

test('work keys are stable, differ by place and settings, and fit PARAM_ALPHANUMEXT', () => {
    const config = '{"schema":"cyberlab-v1","module":"crypto_classic","preset":"caesar-shift"}';
    assert.equal(workKey(0, config), workKey(0, config));
    assert.notEqual(workKey(0, config), workKey(1, config));
    assert.notEqual(workKey(0, config), workKey(0, config.replace('caesar', 'vigenere')));
    assert.match(workKey(12, config), /^[A-Za-z0-9_-]{1,64}$/);
    assert.match(workKey(0, null), /^w0_/);
});

test('a state equal to the original is sent as empty, so the copy is removed', () => {
    const original = {text: 'HELLO', shift: '3', decrypt: false};
    assert.equal(stateText({shift: '3', decrypt: false, text: 'HELLO'}, original), '');
    assert.ok(sameState({a: '1', b: true}, {b: true, a: '1'}));
    assert.ok(!sameState({a: '1'}, {a: '1', b: true}));
    const changed = {text: 'HELLO', shift: '4', decrypt: false};
    assert.deepEqual(JSON.parse(stateText(changed, original)), changed);
});

test('only objects of strings and booleans are taken as states', () => {
    assert.deepEqual(parseState('{"a":"x","b":true}'), {a: 'x', b: true});
    assert.equal(parseState(''), null);
    assert.equal(parseState(null), null);
    assert.equal(parseState('not json'), null);
    assert.equal(parseState('[1,2]'), null);
    assert.equal(parseState('{"a":{"b":1}}'), null);
    assert.equal(parseState('{"a":3}'), null);
});

test('the newer of the browser and the server copy opens', () => {
    const local = {state: {a: 'local'}, time: 100};
    const server = {state: {a: 'server'}, time: 200};
    assert.deepEqual(newerCopy(local, server), {a: 'server'});
    assert.deepEqual(newerCopy({...local, time: 300}, server), {a: 'local'});
    assert.deepEqual(newerCopy(local, null), {a: 'local'});
    assert.deepEqual(newerCopy(null, server), {a: 'server'});
    assert.equal(newerCopy(null, null), null);
});

test('the class panel counts and filters by status', () => {
    const copies = [{status: 'ok'}, {status: 'bad'}, {status: ''}, {status: 'weird'}, {status: 'ok'}];
    const counts = countByStatus(copies, [{userid: 9}]);
    assert.deepEqual(counts, {all: 5, ok: 2, bad: 1, '': 2, notstarted: 1});
    assert.equal(filterCopies(copies, 'all').length, 5);
    assert.equal(filterCopies(copies, 'ok').length, 2);
    assert.equal(filterCopies(copies, '').length, 2);
    const parts = barParts(counts);
    assert.deepEqual(parts.map((p) => p.key), ['ok', 'bad', '', 'notstarted']);
    assert.equal(parts[0].percent, 33.3);
});

test('projector mode numbers the students once, by id', () => {
    const add = anonymizer();
    add([{userid: 30}, {userid: 10}]);
    add([{userid: 20}, {userid: 10}]);
    assert.deepEqual([10, 30, 20].map((id) => add.number(id)), [1, 2, 3]);
    assert.equal(add.number(99), 0);
});

test('students poll slowly, faster while following, and back off after failures', () => {
    assert.equal(nextDelay(0, false), POLL);
    assert.equal(nextDelay(0, true), FOLLOW_POLL);
    assert.equal(nextDelay(1, true), BACKOFF[0]);
    assert.equal(nextDelay(10, false), BACKOFF[BACKOFF.length - 1]);
});
