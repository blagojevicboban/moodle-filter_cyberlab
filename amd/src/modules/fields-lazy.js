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
 * Field and value helpers shared by the tools of the modern cryptography.
 *
 * @module     filter_cyberlab/modules/fields-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

const given = (value, fallback) => (value === undefined ? fallback : value);

export const textField = (p, name, label, fallback = '') => ({name, label, type: 'textarea', value: given(p[name], fallback)});

export const lineField = (p, name, label, fallback = '') => ({name, label, type: 'text', value: given(p[name], fallback)});

export const numberField = (p, name, label, fallback) => ({name, label, type: 'number', value: given(p[name], fallback)});

export const checkField = (p, name, label, fallback = false) => ({name, label, type: 'checkbox',
    value: !!given(p[name], fallback)});

/**
 * A select field; the first option is the default.
 *
 * @param {Object} p scenario params
 * @param {string} name
 * @param {string} label language key
 * @param {string[][]} options [value, language key]
 * @returns {Object}
 */
export const selectField = (p, name, label, options) => ({name, label, type: 'select',
    options: options.map(([value, key]) => ({value, label: key})),
    value: options.some(([value]) => value === String(p[name])) ? String(p[name]) : options[0][0]});

export const output = (name, label) => ({name, label});

export const picture = (name, label) => ({name, label, picture: true});

export const failed = (key, a) => ({outputs: {}, status: {key, a, ok: false}});

/**
 * A whole number of at most 12 digits.
 *
 * @param {string} value
 * @returns {bigint|null}
 */
export const big = (value) => (/^\s*\d{1,12}\s*$/.test(String(value)) ? BigInt(String(value).trim()) : null);
