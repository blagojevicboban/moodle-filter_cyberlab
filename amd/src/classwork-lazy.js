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
 * The class view of an exercise: a student's changed copy (the values of the fields of the tool) and its status line
 * are sent to the server (filter_cyberlab_save_work); the teacher opens the Class panel and sees the copies of the
 * students as cards (name, green or red status, the fields that differ from the original), refreshed while it is open,
 * shows one large on the projector or opens it in their own tool. As the class view of filter_codelab.
 *
 * A bar of the class sums up the statuses and filters the cards with one click; with the names hidden (projector mode)
 * the students are Student 1, Student 2... in the same order all through the session.
 *
 * @module     filter_cyberlab/classwork-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
import Ajax from 'core/ajax';
import {getStrings} from 'core/str';
import {FILTERS, anonymizer, barParts, countByStatus, filterCopies, parseState, stateText} from './workstate-lazy';

/** Seconds between two refreshes of an open Class panel. */
const REFRESH_SECONDS = 20;

/** Lines of a value shown on a card. */
const CARD_LINES = 4;

const KEYS = ['classwork', 'classworkall', 'classworkanon', 'classworkbad', 'classworkclose', 'classworkcount',
    'classworkempty', 'classworkfilter', 'classworkfull', 'classworknone', 'classworknotrun', 'classworknotstarted',
    'classworkok', 'classworkrefresh', 'classworksame', 'classworkstudent', 'classworkuse'];

/** Where the projector mode (names hidden) is kept for the next pages. */
const ANON_KEY = 'filter_cyberlab_classanon';

/**
 * Whether the names were hidden on the last page (localStorage may be unavailable: then they are shown).
 *
 * @returns {boolean}
 */
const anonStored = () => {
    try {
        return window.localStorage.getItem(ANON_KEY) === '1';
    } catch (e) {
        return false;
    }
};

/**
 * Keep the projector mode for the next pages.
 *
 * @param {boolean} on
 */
const storeAnon = (on) => {
    try {
        window.localStorage.setItem(ANON_KEY, on ? '1' : '0');
    } catch (e) {
        // Private mode: only this page.
    }
};

let strings = null;

/**
 * Strings, loaded once.
 *
 * @returns {Promise<Object<string, string>>}
 */
export const loadClassStrings = async() => {
    if (!strings) {
        const values = await getStrings(KEYS.map((key) => ({key, component: 'filter_cyberlab'})));
        strings = Object.fromEntries(KEYS.map((key, i) => [key, values[i]]));
    }
    return strings;
};

/**
 * What a student sends: the copy after a change, with the status line; the original state removes the copy. Sends
 * are spaced a little, so typing does not send every key.
 *
 * @param {number} contextid
 * @param {string} workkey which exercise of the page
 * @param {Object} original the state the tool started with
 * @returns {function(Object, string): void} send(state, status)
 */
export const sharer = (contextid, workkey, original) => {
    let timer = null;
    let last = null;
    return (state, status) => {
        clearTimeout(timer);
        timer = setTimeout(() => {
            const text = stateText(state, original);
            const key = `${status}\n${text}`;
            if (key === last) {
                return;
            }
            last = key;
            Ajax.call([{methodname: 'filter_cyberlab_save_work',
                args: {contextid, workkey, state: text, status: text ? status : ''}}])[0].catch(() => {
                last = null;
            });
        }, 1500);
    };
};

/**
 * An element with a class and optional text.
 *
 * @param {string} tag
 * @param {string} className
 * @param {string} [text]
 * @returns {HTMLElement}
 */
const el = (tag, className, text) => {
    const e = document.createElement(tag);
    e.className = className;
    if (text !== undefined) {
        e.textContent = text;
    }
    return e;
};

/**
 * A small button.
 *
 * @param {string} text
 * @param {string} action
 * @returns {HTMLButtonElement}
 */
const button = (text, action) => {
    const b = el('button', 'btn btn-outline-secondary btn-sm', text);
    b.type = 'button';
    b.dataset.action = action;
    return b;
};

/**
 * The fields of a copy as a list: on a card only the changed ones (shortened), large all of them with the changed ones
 * marked.
 *
 * @param {Array<{label: string, value: string, changed: boolean}>} fields of the tool's describe()
 * @param {boolean} all
 * @param {Object<string, string>} s strings
 * @returns {HTMLElement}
 */
const fieldList = (fields, all, s) => {
    const shown = all ? fields : fields.filter((f) => f.changed);
    if (!shown.length) {
        return el('p', 'cyberlab-class-same small cyberlab-muted mb-1', s.classworksame);
    }
    const list = el('dl', 'cyberlab-class-fields mb-1');
    shown.forEach((f) => {
        const lines = f.value.split('\n');
        const value = !all && lines.length > CARD_LINES ? `${lines.slice(0, CARD_LINES).join('\n')}\n…` : f.value;
        list.append(el('dt', f.changed ? 'cyberlab-class-changed' : '', f.label), el('dd', 'cyberlab-mono', value));
    });
    return list;
};

/**
 * One copy shown large over the page (for the projector); Escape or Close ends it.
 *
 * @param {Array<Object>} fields of the tool's describe()
 * @param {Object<string, string>} s strings
 * @param {HTMLElement} back the element that gets the focus again
 * @param {string} name the name shown (Student N in the projector mode)
 */
const showLarge = (fields, s, back, name) => {
    const overlay = el('div', 'cyberlab-class-full');
    overlay.setAttribute('role', 'dialog');
    overlay.setAttribute('aria-modal', 'true');
    overlay.setAttribute('aria-label', name);
    const head = el('div', 'cyberlab-class-fullhead');
    const close = button(s.classworkclose, 'classfullclose');
    head.append(el('strong', '', name), close);
    overlay.append(head, fieldList(fields, true, s));
    document.body.append(overlay);
    const end = () => {
        overlay.remove();
        document.removeEventListener('keydown', onKey, true);
        back.focus();
    };
    const onKey = (e) => {
        if (e.key === 'Escape') {
            e.preventDefault();
            end();
        }
    };
    close.addEventListener('click', end);
    document.addEventListener('keydown', onKey, true);
    close.focus();
};

/**
 * The Class panel of a teacher: opened and closed by its button, put after an element.
 *
 * @param {HTMLButtonElement} toggle
 * @param {HTMLElement} after
 * @param {number} contextid
 * @param {string} workkey
 * @param {Object} tool the controller of the teacher's tool (describe, setState)
 */
export const classPanel = async(toggle, after, contextid, workkey, tool) => {
    const s = await loadClassStrings();
    const panel = el('div', 'cyberlab-class');
    panel.hidden = true;
    after.after(panel);
    toggle.setAttribute('aria-expanded', 'false');
    let timer = null;
    const status = {ok: s.classworkok, bad: s.classworkbad, '': s.classworknotrun, notstarted: s.classworknotstarted};
    // The chosen filter, projector mode and the last copies: they stay when the panel refreshes.
    let filter = 'all';
    let anon = anonStored();
    const numbers = anonymizer();
    let last = [];
    let waiting = [];
    const nameOf = (user) => (anon ? s.classworkstudent.replace('{$a}', String(numbers.number(user.userid)))
        : user.fullname);

    const statusBar = (counts) => {
        const bar = el('div', 'cyberlab-class-bar');
        // The filter buttons under it say the same to screen readers.
        bar.setAttribute('aria-hidden', 'true');
        barParts(counts).forEach((part) => {
            const segment = el('div', `cyberlab-class-barpart cyberlab-class-${part.key || 'notrun'}`, String(part.count));
            segment.style.width = `${part.percent}%`;
            segment.title = `${status[part.key]}: ${part.count}`;
            segment.addEventListener('click', () => {
                filter = part.key;
                draw(last, waiting);
            });
            bar.append(segment);
        });
        return bar;
    };

    const filterButtons = (counts) => {
        const group = el('div', 'btn-group btn-group-sm flex-wrap cyberlab-class-filter');
        group.setAttribute('role', 'group');
        group.setAttribute('aria-label', s.classworkfilter);
        FILTERS.filter((key) => key !== 'notstarted' || counts.notstarted > 0 || filter === key).forEach((key) => {
            const b = button(key === 'all' ? s.classworkall : status[key], 'classfilter');
            b.dataset.filter = key;
            b.setAttribute('aria-pressed', key === filter ? 'true' : 'false');
            b.classList.toggle('active', key === filter);
            b.append(' ', el('span', 'badge bg-secondary', String(counts[key])));
            b.addEventListener('click', () => {
                filter = key;
                draw(last, waiting);
            });
            group.append(b);
        });
        return group;
    };

    const draw = (copies, notstarted = []) => {
        last = copies;
        waiting = notstarted;
        numbers([...copies, ...notstarted]);
        // A redraw keeps the keyboard focus on the filter button that had it.
        const focused = panel.contains(document.activeElement) ? document.activeElement.dataset?.filter : undefined;
        panel.replaceChildren();
        const head = el('div', 'cyberlab-class-head');
        const count = el('span', 'font-weight-bold', s.classworkcount.replace('{$a}', String(copies.length)));
        count.setAttribute('role', 'status');
        const refresh = button(s.classworkrefresh, 'classrefresh');
        refresh.addEventListener('click', load);
        // Projector mode: Student 1, Student 2... instead of the names.
        const anonBtn = button(s.classworkanon, 'classanon');
        anonBtn.setAttribute('aria-pressed', anon ? 'true' : 'false');
        anonBtn.classList.toggle('active', anon);
        anonBtn.addEventListener('click', () => {
            anon = !anon;
            storeAnon(anon);
            draw(last, waiting);
            panel.querySelector('[data-action="classanon"]')?.focus();
        });
        const close = button(s.classworkclose, 'classclose');
        close.addEventListener('click', () => toggle.click());
        head.append(count, anonBtn, refresh, close);
        panel.append(head);
        if (!copies.length && !notstarted.length) {
            panel.append(el('p', 'mb-0', s.classworkempty));
            return;
        }
        const counts = countByStatus(copies, notstarted);
        const filters = filterButtons(counts);
        panel.append(statusBar(counts), filters);
        if (focused !== undefined) {
            filters.querySelector(`[data-filter="${focused}"]`)?.focus();
        }
        if (filter === 'notstarted') {
            if (!notstarted.length) {
                panel.append(el('p', 'mb-0', s.classworknone));
                return;
            }
            const list = el('ul', 'cyberlab-class-waiting');
            const sorted = [...notstarted].sort(anon ? (a, b) => numbers.number(a.userid) - numbers.number(b.userid)
                : (a, b) => a.fullname.localeCompare(b.fullname));
            sorted.forEach((user) => list.append(el('li', '', nameOf(user))));
            panel.append(list);
            return;
        }
        const shown = filterCopies(copies, filter);
        if (!shown.length) {
            panel.append(el('p', 'mb-0', copies.length ? s.classworknone : s.classworkempty));
            return;
        }
        const grid = el('div', 'cyberlab-class-grid');
        shown.forEach((copy) => {
            const state = parseState(copy.state) || {};
            const fields = tool.describe(state);
            const card = el('div', 'cyberlab-class-card');
            card.dataset.userid = String(copy.userid);
            const top = el('div', 'cyberlab-class-cardhead');
            const badge = el('span', `badge cyberlab-class-${copy.status || 'notrun'}`, status[copy.status] ?? status['']);
            const time = el('span', 'cyberlab-class-time',
                new Date(copy.timemodified * 1000).toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'}));
            const name = nameOf(copy);
            top.append(el('strong', '', name), badge, time);
            const tools = el('div', 'cyberlab-class-tools');
            const large = button(s.classworkfull, 'classfull');
            large.addEventListener('click', () => showLarge(fields, s, large, name));
            const open = button(s.classworkuse, 'classuse');
            open.addEventListener('click', () => tool.setState(state));
            tools.append(large, open);
            card.append(top, fieldList(fields, false, s), tools);
            grid.append(card);
        });
        panel.append(grid);
    };

    const load = async() => {
        try {
            const result = await Ajax.call([{methodname: 'filter_cyberlab_get_class_work', args: {contextid, workkey}}])[0];
            if (!panel.hidden) {
                draw(result.copies, result.notstarted || []);
            }
        } catch (e) {
            panel.replaceChildren(el('p', 'text-danger mb-0', e?.message || String(e)));
        }
    };

    toggle.addEventListener('click', () => {
        const open = panel.hidden;
        panel.hidden = !open;
        toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
        clearInterval(timer);
        if (open) {
            load();
            timer = setInterval(load, REFRESH_SECONDS * 1000);
        } else {
            panel.replaceChildren();
        }
    });
};
