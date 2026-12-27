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
 * Tests of the cyberlab-v1 schema validator.
 *
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {validate, parseConfig} from '../../amd/src/schema-lazy.js';

const good = {
    schema: 'cyberlab-v1',
    module: 'appsec_sqli',
    title: 'SQL Injection',
    mode: 'attack_and_fix',
    seed: 'dynamic',
    hints: ['one', 'two'],
    grading: {
        type: 'composite',
        steps: [
            {id: 'exploit', type: 'flag', weight: 50},
            {id: 'patch', type: 'code_fix_pattern', weight: 50},
        ],
    },
};

test('the example of the plan is valid', () => {
    assert.deepEqual(validate(good), {ok: true, errors: []});
});

test('wrong schema, module and mode are reported', () => {
    const r = validate({...good, schema: 'x', module: 'nope', mode: 'bad'});
    assert.deepEqual(r.errors, ['schema', 'module', 'mode']);
});

test('composite weights must add up to 100', () => {
    const bad = {...good, grading: {type: 'composite', steps: [{id: 'a', type: 'flag', weight: 40}]}};
    assert.deepEqual(validate(bad).errors, ['weights_sum']);
});

test('duplicate step ids are rejected', () => {
    const bad = {...good, grading: {type: 'composite', steps: [
        {id: 'a', type: 'flag', weight: 50}, {id: 'a', type: 'flag', weight: 50}]}};
    assert.ok(validate(bad).errors.includes('step_id'));
});

test('non-objects and arrays are rejected', () => {
    assert.equal(validate(null).ok, false);
    assert.equal(validate([]).ok, false);
});

test('parseConfig returns null for broken or invalid JSON', () => {
    assert.equal(parseConfig('{'), null);
    assert.equal(parseConfig(''), null);
    assert.equal(parseConfig(JSON.stringify({schema: 'x'})), null);
    assert.deepEqual(parseConfig(JSON.stringify(good)), good);
});

test('preset and params are optional but must have the right type', () => {
    assert.equal(validate({...good, preset: 'caesar-brute', params: {tool: 'caesar'}}).ok, true);
    assert.deepEqual(validate({...good, preset: 5}).errors, ['preset']);
    assert.deepEqual(validate({...good, params: []}).errors, ['params']);
    assert.deepEqual(validate({...good, params: 'x'}).errors, ['params']);
});
