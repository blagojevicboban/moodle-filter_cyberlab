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
 * The cyberlab-v1 scenario format: validation of an exercise configuration.
 *
 * Pure functions without Moodle imports, so the same file is used by the viewer and by the Node tests.
 *
 * @module     filter_cyberlab/schema-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

export const SCHEMA = 'cyberlab-v1';

/** Modules a scenario can use. */
export const MODULES = [
    'crypto_classic', 'crypto_modern', 'password_lab',
    'appsec_sqli', 'appsec_xss', 'appsec_jwt', 'appsec_idor', 'appsec_cookies',
    'forensics_logs', 'forensics_headers', 'phishing_lab',
];

export const MODES = ['attack_and_fix', 'analyse', 'ctf', 'calculate'];

/** Step types of a grading definition. */
export const STEP_TYPES = [
    'flag', 'dynamic_flag', 'forensics_select', 'code_fix_pattern',
    'crypto_calc', 'password_policy', 'hash_crack', 'matrix', 'order',
];

/** Largest serialized scenario in bytes. */
export const MAX_BYTES = 256 * 1024;

/**
 * Validate a grading definition.
 *
 * @param {*} grading
 * @returns {string[]} error codes, empty when valid
 */
const validateGrading = (grading) => {
    if (grading === undefined) {
        return [];
    }
    if (!grading || typeof grading !== 'object') {
        return ['grading'];
    }
    if (grading.type !== 'composite') {
        return STEP_TYPES.includes(grading.type) ? [] : ['grading_type'];
    }
    const steps = grading.steps;
    if (!Array.isArray(steps) || steps.length === 0) {
        return ['grading_steps'];
    }
    const errors = [];
    let total = 0;
    const ids = new Set();
    steps.forEach((step) => {
        if (!step || typeof step.id !== 'string' || ids.has(step.id)) {
            errors.push('step_id');
            return;
        }
        ids.add(step.id);
        if (!STEP_TYPES.includes(step.type)) {
            errors.push('step_type');
        }
        if (!Number.isInteger(step.weight) || step.weight <= 0) {
            errors.push('step_weight');
        } else {
            total += step.weight;
        }
    });
    if (!errors.length && total !== 100) {
        errors.push('weights_sum');
    }
    return errors;
};

const isPlainObject = (value) => !!value && typeof value === 'object' && !Array.isArray(value);

// Field checks in the order their error codes are reported: [code, predicate that is true when the field is invalid].
const FIELD_CHECKS = [
    ['schema', (c) => c.schema !== SCHEMA],
    ['module', (c) => !MODULES.includes(c.module)],
    ['mode', (c) => c.mode !== undefined && !MODES.includes(c.mode)],
    ['title', (c) => c.title !== undefined && typeof c.title !== 'string'],
    ['seed', (c) => c.seed !== undefined && c.seed !== 'dynamic' && !Number.isInteger(c.seed)],
    ['preset', (c) => c.preset !== undefined && typeof c.preset !== 'string'],
    ['params', (c) => c.params !== undefined && !isPlainObject(c.params)],
    ['hints', (c) => c.hints !== undefined && (!Array.isArray(c.hints) || c.hints.some((h) => typeof h !== 'string'))],
];

/**
 * Validate a cyberlab-v1 scenario.
 *
 * The scenario holds no secret: expected flags and answers are never part of it (they are derived on the server).
 *
 * @param {*} config parsed JSON
 * @returns {{ok: boolean, errors: string[]}}
 */
export const validate = (config) => {
    if (!isPlainObject(config)) {
        return {ok: false, errors: ['not_object']};
    }
    const errors = FIELD_CHECKS.filter(([, invalid]) => invalid(config)).map(([code]) => code);
    errors.push(...validateGrading(config.grading));
    return {ok: errors.length === 0, errors};
};

/**
 * Parse the data-cyberlab attribute of an embed.
 *
 * @param {string|null} raw
 * @returns {Object|null} the valid scenario or null
 */
export const parseConfig = (raw) => {
    if (typeof raw !== 'string' || raw === '' || raw.length > MAX_BYTES) {
        return null;
    }
    try {
        const config = JSON.parse(raw);
        return validate(config).ok ? config : null;
    } catch (e) {
        return null;
    }
};
