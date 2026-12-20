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
 * Tests of the mini SQL engine.
 *
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {runQuery, formatRows} from '../../amd/src/lib/minisql-lazy.js';

const db = {
    users: {columns: ['id', 'name', 'password'], rows: [[1, 'admin', 's3'], [2, 'alice', 'w0']]},
    products: {columns: ['id', 'name', 'price'], rows: [[1, 'Pen', 2], [2, 'Book', 9]]},
};

test('select with where and comparison', () => {
    const r = runQuery("SELECT * FROM users WHERE name = 'alice' AND password = 'w0'", db);
    assert.deepEqual(r.rows, [[2, 'alice', 'w0']]);
    assert.deepEqual(runQuery('SELECT name FROM products WHERE price > 5', db).rows, [['Book']]);
    assert.deepEqual(runQuery('SELECT * FROM users', db).rows.length, 2);
});

test('string comparison ignores case and LIKE uses wildcards', () => {
    assert.equal(runQuery("SELECT * FROM users WHERE name = 'ADMIN'", db).rows.length, 1);
    assert.deepEqual(runQuery("SELECT name FROM products WHERE name LIKE '%oo%'", db).rows, [['Book']]);
});

test('a comment cuts the rest of the query', () => {
    assert.equal(runQuery("SELECT * FROM users WHERE name = 'admin' -- ' AND password = 'x'", db).rows.length, 1);
    assert.equal(runQuery("SELECT * FROM users WHERE name = 'admin' # rest", db).rows.length, 1);
});

test('OR with a true condition returns every row', () => {
    assert.equal(runQuery("SELECT * FROM users WHERE name = '' OR '1'='1' -- x", db).rows.length, 2);
});

test('union appends rows of another table and checks the column count', () => {
    const r = runQuery("SELECT name, price FROM products WHERE name = 'x' UNION SELECT name, password FROM users", db);
    assert.deepEqual(r.rows, [['admin', 's3'], ['alice', 'w0']]);
    assert.equal(runQuery('SELECT name FROM products UNION SELECT name, password FROM users', db).error, 'column_count');
});

test('errors have codes', () => {
    assert.equal(runQuery("SELECT * FROM users WHERE name = 'admin'' ", db).error, 'syntax');
    assert.equal(runQuery('SELECT * FROM nothing', db).error, 'unknown_table');
    assert.equal(runQuery('SELECT * FROM users WHERE nope = 1', db).error, 'unknown_column');
    assert.equal(runQuery('DROP TABLE users', db).error, 'syntax');
});

test('placeholders are bound as values, never parsed', () => {
    const r = runQuery('SELECT * FROM users WHERE name = ? AND password = ?', db, ["admin' --", '']);
    assert.equal(r.rows.length, 0);
    assert.equal(runQuery('SELECT * FROM users WHERE name = ?', db, ['alice']).rows.length, 1);
});

test('formatRows joins cells and lines', () => {
    assert.equal(formatRows([[1, 'a'], [2, 'b']]), '1 | a\n2 | b');
});
