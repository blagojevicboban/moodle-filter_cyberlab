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
 * Password laboratory: entropy, search time, salting and a rainbow table. Cracking stored hashes and the access control
 * matrix are in attack_tools.
 *
 * @module     filter_cyberlab/modules/password_lab-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {poolSize, entropyBits, crackSeconds, humanDuration, saltedHash, buildTable, COMMON_PASSWORDS} from '../lib/password-lazy';

import {TOOLS as ATTACK_TOOLS} from './attack_tools-lazy';

const RATES = [
    {value: '1000', label: 'rate_online'},
    {value: '10000000000', label: 'rate_gpu'},
    {value: '1000000000000', label: 'rate_cluster'},
];

let tablePromise = null;

const entropy = (p) => ({
    fields: [{name: 'password', label: 'label_password', type: 'text', value: p.password || ''},
        {name: 'rate', label: 'label_rate', type: 'select', options: RATES, value: p.rate || '10000000000'}],
    outputs: [{name: 'pool', label: 'label_pool'}, {name: 'bits', label: 'label_entropy'}, {name: 'time', label: 'label_time'}],
    keys: ['dur_second', 'dur_minute', 'dur_hour', 'dur_day', 'dur_year', 'dur_centuries', 'pw_common', 'pw_empty'],
    compute: (v, t) => {
        if (v.password === '') {
            return {outputs: {}, status: {key: 'pw_empty', ok: false}};
        }
        const bits = entropyBits(v.password);
        const d = humanDuration(crackSeconds(bits, Number(v.rate)));
        const common = COMMON_PASSWORDS.includes(v.password.toLowerCase());
        return {
            outputs: {pool: String(poolSize(v.password)), bits: bits.toFixed(1),
                time: t('dur_' + d.unit, d.value < 10 ? d.value.toFixed(1) : String(Math.round(d.value)))},
            status: common ? {key: 'pw_common', ok: false} : null,
        };
    },
});

const rainbow = (p) => ({
    fields: [{name: 'password', label: 'label_password', type: 'text', value: p.password || ''},
        {name: 'usesalt', label: 'label_use_salt', type: 'checkbox', value: p.usesalt === true},
        {name: 'salt', label: 'label_salt', type: 'text', value: p.salt || 'k9Zq'}],
    outputs: [{name: 'hash', label: 'label_stored_hash'}, {name: 'table', label: 'label_table_size'}],
    keys: ['rainbow_found', 'rainbow_notfound', 'pw_empty'],
    compute: async(v) => {
        if (v.password === '') {
            return {outputs: {}, status: {key: 'pw_empty', ok: false}};
        }
        tablePromise = tablePromise || buildTable(COMMON_PASSWORDS);
        const table = await tablePromise;
        const hash = await saltedHash(v.password, v.usesalt ? v.salt : '');
        const found = table.get(hash);
        return {
            outputs: {hash, table: String(table.size)},
            status: found === undefined ? {key: 'rainbow_notfound', ok: true} : {key: 'rainbow_found', a: found, ok: false},
        };
    },
});

const TOOLS = {entropy, rainbow, ...ATTACK_TOOLS};

/**
 * Descriptor of the tool.
 *
 * @param {Object} p scenario params
 * @returns {Object}
 */
export const describe = (p) => (TOOLS[p.tool] || entropy)(p);
