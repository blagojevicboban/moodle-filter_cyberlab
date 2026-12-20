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
 * The parts of the class view, follow the teacher and the reader's own copy that need no browser: the key of an
 * exercise, the states of the tools, the counts of the class panel and the delays of the polls. As in filter_codelab.
 *
 * @module     filter_cyberlab/workstate-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

/** Milliseconds between the polls of a student: looking for a broadcast, following one; and after failures. */
export const POLL = 5000;
export const FOLLOW_POLL = 1500;
export const BACKOFF = [5000, 10000, 30000];

/** Milliseconds between the sends of the teacher while the tool changes. */
export const SEND = 1000;

/** The filters of the Class panel, in the order of their buttons: all copies, one status, or the students without a copy. */
export const FILTERS = ['all', 'ok', 'bad', '', 'notstarted'];

/** The statuses of the bar of the class, in its order. */
export const BAR = ['ok', 'bad', '', 'notstarted'];

/**
 * A short hash of a text (djb2 with addition, modulo 2^32), in base 36.
 *
 * @param {string} text
 * @returns {string}
 */
export const hash = (text) => {
    let h = 5381;
    for (let i = 0; i < text.length; i++) {
        h = (h * 33 + text.charCodeAt(i)) % 4294967296;
    }
    return h.toString(36);
};

/**
 * Which exercise of the page: its place and a hash of its settings, so a changed exercise does not get old copies.
 * Only letters, digits, _ and -, as the web services take it (PARAM_ALPHANUMEXT).
 *
 * @param {number} index place of the exercise on the page
 * @param {string} config the data-config of the exercise
 * @returns {string}
 */
export const workKey = (index, config) => `w${index}_${hash(config || '')}`;

/**
 * Two states with the same values (the order of the fields does not matter).
 *
 * @param {Object} a
 * @param {Object} b
 * @returns {boolean}
 */
export const sameState = (a, b) => {
    const ka = Object.keys(a || {});
    return ka.length === Object.keys(b || {}).length && ka.every((k) => (b || {})[k] === a[k]);
};

/**
 * A state as the server keeps it: JSON, or '' when it is the original (then the copy is removed).
 *
 * @param {Object} state
 * @param {Object} original
 * @returns {string}
 */
export const stateText = (state, original) => (sameState(state, original) ? '' : JSON.stringify(state));

/**
 * A state read from the server or the browser; null when it is not an object of field values.
 *
 * @param {?string} text
 * @returns {?Object}
 */
export const parseState = (text) => {
    if (!text) {
        return null;
    }
    try {
        const value = JSON.parse(text);
        if (!value || typeof value !== 'object' || Array.isArray(value)) {
            return null;
        }
        return Object.values(value).every((v) => typeof v === 'string' || typeof v === 'boolean') ? value : null;
    } catch (e) {
        return null;
    }
};

/**
 * Which saved copy opens: the one from the browser or the one from the server, the newer of the two.
 *
 * @param {?{state: Object, time: number}} local seconds
 * @param {?{state: Object, time: number}} server seconds
 * @returns {?Object} the state, or null for none
 */
export const newerCopy = (local, server) => {
    if (local && (!server || local.time >= server.time)) {
        return local.state;
    }
    return server ? server.state : null;
};

/**
 * The status of a copy as the filters know it: ok, bad, or '' (none, also for an unknown status).
 *
 * @param {{status: string}} copy
 * @returns {string}
 */
const statusKey = (copy) => (copy.status === 'ok' || copy.status === 'bad' ? copy.status : '');

/**
 * How many copies (or students) each filter shows.
 *
 * @param {Array<{status: string}>} copies
 * @param {Array<Object>} [notstarted] the students without a copy
 * @returns {Object<string, number>} all, ok, bad, '' (no status) and notstarted
 */
export const countByStatus = (copies, notstarted = []) => {
    const counts = {all: copies.length, ok: 0, bad: 0, '': 0, notstarted: notstarted.length};
    copies.forEach((copy) => {
        counts[statusKey(copy)]++;
    });
    return counts;
};

/**
 * The copies a filter shows, in their order.
 *
 * @param {Array<{status: string}>} copies
 * @param {string} filter one of FILTERS
 * @returns {Array<{status: string}>}
 */
export const filterCopies = (copies, filter) =>
    (filter === 'all' ? copies : copies.filter((copy) => statusKey(copy) === filter));

/**
 * The names of the projector mode: each student gets a number the first time they are seen (the students of one load
 * in the order of their id), so a student keeps their number while the page is open.
 *
 * @returns {function(Array<{userid: number}>): void} numbers the students not numbered yet; its .number(userid) gives
 *     the number of a student
 */
export const anonymizer = () => {
    const numbers = new Map();
    const add = (users) => {
        users.map((u) => Number(u.userid)).filter((id) => !numbers.has(id)).sort((a, b) => a - b)
            .forEach((id) => numbers.set(id, numbers.size + 1));
    };
    add.number = (userid) => numbers.get(Number(userid)) || 0;
    return add;
};

/**
 * The parts of the bar of the class: each status with its count and its share of the students, in percent.
 *
 * @param {Object<string, number>} counts of countByStatus
 * @returns {Array<{key: string, count: number, percent: number}>} only the statuses with students
 */
export const barParts = (counts) => {
    const total = BAR.reduce((sum, key) => sum + counts[key], 0);
    return BAR.filter((key) => counts[key] > 0)
        .map((key) => ({key, count: counts[key], percent: Math.round(counts[key] * 1000 / total) / 10}));
};

/**
 * The delay of the next poll of a student after failures in a row.
 *
 * @param {number} failures
 * @param {boolean} following
 * @returns {number} milliseconds
 */
export const nextDelay = (failures, following) => {
    if (failures > 0) {
        return BACKOFF[Math.min(failures, BACKOFF.length) - 1];
    }
    return following ? FOLLOW_POLL : POLL;
};
