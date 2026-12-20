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
 * A tiny SQL engine over in-memory tables: just enough SELECT, WHERE, LIKE and UNION for the injection exercises.
 *
 * @module     filter_cyberlab/lib/minisql-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

/** An error with a code the exercises can translate. */
class SqlError extends Error {
    /**
     * @param {string} code syntax, unknown_table, unknown_column or column_count
     */
    constructor(code) {
        super(code);
        this.code = code;
    }
}

const KEYWORDS = ['SELECT', 'FROM', 'WHERE', 'AND', 'OR', 'NOT', 'LIKE', 'UNION', 'ALL', 'LIMIT'];

/**
 * Split SQL text into tokens. Comments (-- and # to the end of the line, and block comments) are dropped.
 *
 * @param {string} sql
 * @returns {{type: string, value: *}[]}
 */
const tokenize = (sql) => {
    const tokens = [];
    let i = 0;
    while (i < sql.length) {
        const rest = sql.slice(i);
        let m;
        if ((m = /^\s+/.exec(rest))) {
            i += m[0].length;
        } else if (/^(--|#)/.test(rest)) {
            const end = rest.indexOf('\n');
            i += end === -1 ? rest.length : end + 1;
        } else if (rest.startsWith('/*')) {
            const end = rest.indexOf('*/');
            i += end === -1 ? rest.length : end + 2;
        } else if (rest[0] === "'") {
            m = /^'((?:[^']|'')*)'/.exec(rest);
            if (!m) {
                throw new SqlError('syntax');
            }
            tokens.push({type: 'str', value: m[1].replace(/''/g, "'")});
            i += m[0].length;
        } else if ((m = /^\d+(?:\.\d+)?/.exec(rest))) {
            tokens.push({type: 'num', value: Number(m[0])});
            i += m[0].length;
        } else if ((m = /^[A-Za-z_][A-Za-z_0-9]*/.exec(rest))) {
            const upper = m[0].toUpperCase();
            tokens.push(KEYWORDS.includes(upper) ? {type: 'kw', value: upper} : {type: 'ident', value: m[0].toLowerCase()});
            i += m[0].length;
        } else if ((m = /^(<=|>=|<>|!=|[=<>(),*;?])/.exec(rest))) {
            tokens.push({type: 'op', value: m[0]});
            i += m[0].length;
        } else {
            throw new SqlError('syntax');
        }
    }
    return tokens;
};

/**
 * A parser over a token list.
 */
class Parser {
    /**
     * @param {{type: string, value: *}[]} tokens
     * @param {Array} params values for ? placeholders
     */
    constructor(tokens, params) {
        this.t = tokens;
        this.i = 0;
        this.params = params;
        this.nextParam = 0;
    }

    peek() {
        return this.t[this.i];
    }

    isKw(word) {
        const tok = this.peek();
        return !!tok && tok.type === 'kw' && tok.value === word;
    }

    isOp(value) {
        const tok = this.peek();
        return !!tok && tok.type === 'op' && tok.value === value;
    }

    expectKw(word) {
        if (!this.isKw(word)) {
            throw new SqlError('syntax');
        }
        this.i++;
    }

    expectOp(value) {
        if (!this.isOp(value)) {
            throw new SqlError('syntax');
        }
        this.i++;
    }

    /**
     * Grammar: select (UNION [ALL] select)* [;]
     *
     * @returns {Object[]} list of selects
     */
    parseQuery() {
        const selects = [this.parseSelect()];
        while (this.isKw('UNION')) {
            this.i++;
            if (this.isKw('ALL')) {
                this.i++;
            }
            selects.push(this.parseSelect());
        }
        if (this.isOp(';')) {
            this.i++;
        }
        if (this.i !== this.t.length) {
            throw new SqlError('syntax');
        }
        return selects;
    }

    parseSelect() {
        this.expectKw('SELECT');
        const columns = [];
        if (this.isOp('*')) {
            this.i++;
            columns.push({star: true});
        } else {
            do {
                columns.push({expr: this.parseOperand()});
            } while (this.isOp(',') && ++this.i);
        }
        this.expectKw('FROM');
        const table = this.peek();
        if (!table || table.type !== 'ident') {
            throw new SqlError('syntax');
        }
        this.i++;
        let where = null;
        if (this.isKw('WHERE')) {
            this.i++;
            where = this.parseOr();
        }
        let limit = Infinity;
        if (this.isKw('LIMIT')) {
            this.i++;
            const n = this.peek();
            if (!n || n.type !== 'num') {
                throw new SqlError('syntax');
            }
            limit = n.value;
            this.i++;
        }
        return {columns, table: table.value, where, limit};
    }

    parseOr() {
        let left = this.parseAnd();
        while (this.isKw('OR')) {
            this.i++;
            const right = this.parseAnd();
            const l = left;
            left = (row) => truthy(l(row)) || truthy(right(row));
        }
        return left;
    }

    parseAnd() {
        let left = this.parseNot();
        while (this.isKw('AND')) {
            this.i++;
            const right = this.parseNot();
            const l = left;
            left = (row) => truthy(l(row)) && truthy(right(row));
        }
        return left;
    }

    parseNot() {
        if (this.isKw('NOT')) {
            this.i++;
            const inner = this.parseNot();
            return (row) => !truthy(inner(row));
        }
        return this.parseComparison();
    }

    parseComparison() {
        const left = this.parseOperand();
        const tok = this.peek();
        if (tok && tok.type === 'kw' && tok.value === 'LIKE') {
            this.i++;
            const right = this.parseOperand();
            return (row) => likeMatch(String(left(row)), String(right(row)));
        }
        if (tok && tok.type === 'op' && ['=', '!=', '<>', '<', '>', '<=', '>='].includes(tok.value)) {
            this.i++;
            const right = this.parseOperand();
            return (row) => compare(tok.value, left(row), right(row));
        }
        return left;
    }

    parseOperand() {
        const tok = this.peek();
        if (!tok) {
            throw new SqlError('syntax');
        }
        this.i++;
        if (tok.type === 'str' || tok.type === 'num') {
            return () => tok.value;
        }
        if (tok.type === 'ident') {
            return (row) => {
                if (!(tok.value in row)) {
                    throw new SqlError('unknown_column');
                }
                return row[tok.value];
            };
        }
        if (tok.type === 'op' && tok.value === '?') {
            if (this.nextParam >= this.params.length) {
                throw new SqlError('syntax');
            }
            const value = this.params[this.nextParam++];
            return () => value;
        }
        if (tok.type === 'op' && tok.value === '(') {
            const inner = this.parseOr();
            this.expectOp(')');
            return inner;
        }
        throw new SqlError('syntax');
    }
}

const truthy = (v) => v !== false && v !== 0 && v !== '' && v !== null;

const compare = (op, a, b) => {
    const [x, y] = typeof a === 'string' && typeof b === 'string' ? [a.toLowerCase(), b.toLowerCase()] : [a, b];
    switch (op) {
        case '=': return x == y;
        case '!=':
        case '<>': return x != y;
        case '<': return x < y;
        case '>': return x > y;
        case '<=': return x <= y;
        default: return x >= y;
    }
};

const likeMatch = (text, pattern) => {
    const source = pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/%/g, '.*').replace(/_/g, '.');
    return new RegExp('^' + source + '$', 'i').test(text);
};

/**
 * Run one SELECT against the tables.
 *
 * @param {Object} select parsed select
 * @param {Object} db {table: {columns: string[], rows: Array[]}}
 * @returns {{columns: string[], rows: Array[]}}
 */
const execSelect = (select, db) => {
    const table = db[select.table];
    if (!table) {
        throw new SqlError('unknown_table');
    }
    const rows = table.rows
        .map((values) => Object.fromEntries(table.columns.map((c, i) => [c, values[i]])))
        .filter((row) => !select.where || truthy(select.where(row)))
        .slice(0, select.limit);
    const columns = select.columns.flatMap((c) => (c.star ? table.columns : ['col']));
    const out = rows.map((row) => select.columns.flatMap((c) => (c.star ? table.columns.map((name) => row[name]) : [c.expr(row)])));
    return {columns, rows: out};
};

/**
 * Run a query. A ? in the SQL is bound to the next value of params and never parsed as SQL (a prepared statement).
 *
 * @param {string} sql
 * @param {Object} db
 * @param {Array} params
 * @returns {{ok: boolean, columns?: string[], rows?: Array[], error?: string}}
 */
export const runQuery = (sql, db, params = []) => {
    try {
        const selects = new Parser(tokenize(sql), params).parseQuery();
        const results = selects.map((s) => execSelect(s, db));
        const width = results[0].columns.length;
        if (results.some((r) => r.columns.length !== width)) {
            throw new SqlError('column_count');
        }
        return {ok: true, columns: results[0].columns, rows: results.flatMap((r) => r.rows)};
    } catch (e) {
        if (e instanceof SqlError) {
            return {ok: false, error: e.code};
        }
        throw e;
    }
};

/**
 * Rows as text, one line per row.
 *
 * @param {Array[]} rows
 * @returns {string}
 */
export const formatRows = (rows) => rows.map((r) => r.join(' | ')).join('\n');
