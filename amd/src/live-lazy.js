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
 * Follow the teacher: a teacher broadcasts an exercise live (the values of the fields of the tool, at most once a
 * second while they change), and the students of the page are offered to follow it. Following is never automatic: the
 * tool then shows the teacher's values with its fields locked, Take a copy keeps them as the student's own, and Stop
 * following brings back the student's values. Short web service calls and polling, so it works on every host. As in
 * filter_codelab.
 *
 * @module     filter_cyberlab/live-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import Ajax from 'core/ajax';
import {getStrings} from 'core/str';
import {POLL, SEND, nextDelay, parseState} from './workstate-lazy';

const KEYS = ['livebroadcast', 'livebroadcaststop', 'livebadge', 'livefollowers', 'liveoffer', 'livefollow',
    'livefollowing', 'livetakecopy', 'livestop', 'livereconnecting', 'liveended'];
let strings = null;

/**
 * The strings of follow the teacher.
 *
 * @returns {Promise<Object<string, string>>}
 */
const loadStrings = async() => {
    if (!strings) {
        const values = await getStrings(KEYS.map((key) => ({key, component: 'filter_cyberlab'})));
        strings = Object.fromEntries(KEYS.map((key, i) => [key, values[i]]));
    }
    return strings;
};

/**
 * Call a web service of the filter.
 *
 * @param {string} name without the prefix filter_cyberlab_live_
 * @param {Object} args
 * @returns {Promise<Object>}
 */
const call = (name, args) => Ajax.call([{methodname: `filter_cyberlab_live_${name}`, args}])[0];

/**
 * The teacher's button Broadcast live and the badge with the followers.
 *
 * @param {Object} args
 * @param {HTMLElement} args.bar where the button and the badge go
 * @param {Object} args.tool the controller of the tool
 * @param {number} args.contextid
 * @param {string} args.workkey
 */
export const broadcaster = async({bar, tool, contextid, workkey}) => {
    const s = await loadStrings();
    const toggle = document.createElement('button');
    toggle.type = 'button';
    toggle.className = 'btn btn-outline-secondary btn-sm cyberlab-live-toggle';
    toggle.dataset.action = 'broadcast';
    toggle.textContent = s.livebroadcast;
    toggle.setAttribute('aria-pressed', 'false');
    const badge = document.createElement('span');
    badge.className = 'cyberlab-live-badge';
    badge.hidden = true;
    badge.setAttribute('role', 'status');
    bar.append(toggle, badge);
    let on = false;
    let sent = '';
    let timer = null;
    const send = async(force = false) => {
        const state = JSON.stringify(tool.getState());
        if (!on || (!force && state === sent)) {
            return;
        }
        sent = state;
        try {
            const result = await call('publish', {contextid, workkey, state, ended: false});
            badge.textContent = `${s.livebadge} · ${s.livefollowers.replace('{$a}', String(result.followers))}`;
        } catch (e) {
            sent = '';
        }
    };
    const end = () => {
        const args = {contextid, workkey, state: '', ended: true};
        // Leaving the page: the end is sent with the page going away (sendBeacon), so followers stop at once.
        const url = `${M.cfg.wwwroot}/lib/ajax/service.php?sesskey=${M.cfg.sesskey}&info=filter_cyberlab_live_publish`;
        const body = JSON.stringify([{index: 0, methodname: 'filter_cyberlab_live_publish', args}]);
        if (!navigator.sendBeacon?.(url, new Blob([body], {type: 'application/json'}))) {
            call('publish', args).catch(() => null);
        }
    };
    toggle.addEventListener('click', () => {
        on = !on;
        toggle.setAttribute('aria-pressed', String(on));
        toggle.textContent = on ? s.livebroadcaststop : s.livebroadcast;
        toggle.classList.toggle('btn-danger', on);
        toggle.classList.toggle('btn-outline-secondary', !on);
        badge.hidden = !on;
        if (on) {
            badge.textContent = s.livebadge;
            sent = '';
            send(true);
            timer = setInterval(() => send(), SEND);
        } else {
            clearInterval(timer);
            end();
        }
    });
    window.addEventListener('pagehide', () => {
        if (on) {
            end();
        }
    });
};

/**
 * The students' side: polling for a broadcast of the exercise, the offer to follow it, and following.
 *
 * @param {Object} args
 * @param {HTMLElement} args.before the element the bar goes before
 * @param {Object} args.tool the controller of the tool
 * @param {function(boolean): void} args.setFollowing tells the page that the tool shows the teacher's values (true) or the
 *     student's own (false), so they are not kept as the student's copy
 * @param {function(): void} args.keep keeps the values the tool shows as the student's copy (Take a copy)
 * @param {number} args.contextid
 * @param {string} args.workkey
 */
export const follower = async({before, tool, setFollowing, keep, contextid, workkey}) => {
    const s = await loadStrings();
    const bar = document.createElement('div');
    bar.className = 'cyberlab-live-bar alert alert-info py-1 px-2 mb-2';
    bar.setAttribute('role', 'status');
    bar.hidden = true;
    const text = document.createElement('span');
    const button = (label, action) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'btn btn-sm btn-primary ml-2';
        b.textContent = label;
        b.addEventListener('click', action);
        return b;
    };
    const state = {seq: 0, following: false, own: null, failures: 0, teacher: '', timer: null};
    const followButton = button(s.livefollow, () => follow());
    const copyButton = button(s.livetakecopy, () => stop(true));
    const stopButton = button(s.livestop, () => stop(false));
    bar.append(text, followButton, copyButton, stopButton);
    before.before(bar);
    const show = (live) => {
        bar.hidden = !live && !state.following;
        followButton.hidden = state.following;
        copyButton.hidden = stopButton.hidden = !state.following;
        text.textContent = (state.following ? s.livefollowing : s.liveoffer).replace('{$a}', state.teacher);
    };
    const follow = () => {
        state.own = tool.getState();
        state.following = true;
        setFollowing(true);
        tool.setReadOnly(true);
        state.seq = 0;
        show(true);
        schedule(0);
    };
    const stop = async(take) => {
        state.following = false;
        tool.setReadOnly(false);
        if (!take) {
            await tool.setState(state.own);
        }
        setFollowing(false);
        if (take) {
            keep();
        }
        state.seq = 0;
        show(false);
        schedule(nextDelay(0, false));
    };
    const poll = async() => {
        if (document.hidden) {
            schedule(POLL);
            return;
        }
        try {
            const result = await call('get', {contextid, workkey, since: state.following ? state.seq : 0,
                following: state.following});
            state.failures = 0;
            if (!result.live) {
                if (state.following) {
                    await stop(false);
                    text.textContent = s.liveended;
                    bar.hidden = false;
                    followButton.hidden = true;
                    setTimeout(() => {
                        if (!state.following) {
                            bar.hidden = true;
                        }
                    }, 4000);
                } else {
                    bar.hidden = true;
                }
            } else {
                if (!result.unchanged) {
                    state.teacher = result.teacher;
                    const values = parseState(result.state);
                    if (state.following && values) {
                        state.seq = result.seq;
                        await tool.setState(values);
                    }
                }
                show(true);
            }
        } catch (e) {
            state.failures++;
            if (!bar.hidden) {
                text.textContent = s.livereconnecting;
            }
        }
        schedule(nextDelay(state.failures, state.following));
    };
    const schedule = (delay) => {
        clearTimeout(state.timer);
        state.timer = setTimeout(poll, delay);
    };
    document.addEventListener('visibilitychange', () => {
        if (!document.hidden) {
            schedule(0);
        }
    });
    schedule(POLL);
};
