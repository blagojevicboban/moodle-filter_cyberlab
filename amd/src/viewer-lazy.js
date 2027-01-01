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
 * Viewer of CyberLab exercises: finds embedded scenarios, loads only the required module on demand and shows the frame.
 *
 * The reader's changes are kept as their own copy, in the browser and (for students) on the server, so the same copy
 * opens on another computer; Restore original goes back to the exercise as it was given. Teachers get the Class panel
 * with the copies of the students (filter_cyberlab/classwork-lazy) and Broadcast live (filter_cyberlab/live-lazy).
 *
 * @module     filter_cyberlab/viewer-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import Ajax from 'core/ajax';
import Templates from 'core/templates';
import Notification from 'core/notification';
import {getString, getStrings} from 'core/str';
import {parseConfig} from './schema-lazy';
import {expand} from './presets-lazy';
import {mount} from './modules/tool-lazy';
import {fullscreenButton} from './fullscreen-lazy';
import {themeButton} from './theme-lazy';
import {classPanel, loadClassStrings, sharer} from './classwork-lazy';
import {broadcaster, follower} from './live-lazy';
import {newerCopy, parseState, stateText, workKey} from './workstate-lazy';

const component = 'filter_cyberlab';

/** Prefix of the reader's copies in localStorage. */
const STORE = 'filter_cyberlab';

/** The page's context and what the reader may do: share a copy, see the class, broadcast, follow. */
let work = {contextid: 0, share: false, view: false, broadcast: false, follow: false};

/** Dynamic per-module loaders so only the exercise's own module is fetched. */
const MODULE_LOADERS = {
    'crypto_classic': () => import('filter_cyberlab/modules/crypto_classic-lazy'),
    'crypto_modern': () => import('filter_cyberlab/modules/crypto_modern-lazy'),
    'password_lab': () => import('filter_cyberlab/modules/password_lab-lazy'),
    'appsec_sqli': () => import('filter_cyberlab/modules/appsec_sqli-lazy'),
    'appsec_xss': () => import('filter_cyberlab/modules/appsec_xss-lazy'),
    'appsec_jwt': () => import('filter_cyberlab/modules/appsec_jwt-lazy'),
    'appsec_idor': () => import('filter_cyberlab/modules/appsec_idor-lazy'),
    'appsec_cookies': () => import('filter_cyberlab/modules/appsec_cookies-lazy'),
    'forensics_logs': () => import('filter_cyberlab/modules/forensics_logs-lazy'),
    'forensics_headers': () => import('filter_cyberlab/modules/forensics_headers-lazy'),
    'phishing_lab': () => import('filter_cyberlab/modules/phishing_lab-lazy'),
};

/**
 * Load the describe() function of one CyberLab module on demand.
 *
 * @param {string} moduleName
 * @returns {Promise<Function|null>}
 */
export const loadDescriber = async(moduleName) => {
    const loader = MODULE_LOADERS[moduleName];
    if (!loader) {
        return null;
    }
    const mod = await loader();
    return typeof mod.describe === 'function' ? mod.describe : null;
};

/**
 * Title and task of a preset exercise from the language files.
 *
 * @param {string} id preset id
 * @returns {Promise<{title: string, task: string}>}
 */
const presetTexts = async(id) => {
    const key = id.replace(/-/g, '_');
    const keys = ['title', 'task'];
    const loaded = await getStrings(keys.map((k) => ({key: `preset_${key}_${k}`, component})));
    return {title: loaded[0], task: loaded[1]};
};

/**
 * Storage of the reader's copy; localStorage may be unavailable (private mode), then nothing is kept.
 *
 * @param {string} key
 * @returns {{get: function(): ?{state: Object, time: number}, set: function(Object): void, remove: function(): void}}
 */
const storage = (key) => ({
    get: () => {
        try {
            const saved = JSON.parse(window.localStorage.getItem(key) || 'null');
            const state = saved && parseState(JSON.stringify(saved.state));
            return state ? {state, time: Number(saved.time) || 0} : null;
        } catch (e) {
            return null;
        }
    },
    set: (state) => {
        try {
            window.localStorage.setItem(key, JSON.stringify({state, time: Math.floor(Date.now() / 1000)}));
        } catch (e) {
            // Full or not allowed: the copy is simply not kept.
        }
    },
    remove: () => {
        try {
            window.localStorage.removeItem(key);
        } catch (e) {
            // Not allowed.
        }
    },
});

/** The reader's copies on the server (filter_cyberlab_get_my_work), asked for once per page. */
let myWork = null;

/**
 * The reader's copies on the server, by work key.
 *
 * @returns {Promise<Map<string, {state: string, timemodified: number}>>}
 */
const loadMyWork = () => {
    if (!myWork) {
        myWork = (!work.share || !work.contextid) ? Promise.resolve(new Map())
            : Ajax.call([{methodname: 'filter_cyberlab_get_my_work', args: {contextid: work.contextid}}])[0]
                .then((result) => new Map(result.copies.map((c) => [c.workkey, c])))
                .catch(() => new Map());
    }
    return myWork;
};

/**
 * A small button of the bar of the exercise.
 *
 * @param {string} text
 * @param {string} action
 * @returns {HTMLButtonElement}
 */
const barButton = (text, action) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'btn btn-outline-secondary btn-sm';
    b.dataset.action = action;
    b.textContent = text;
    return b;
};

/**
 * The reader's own copy (opened again, kept on each change, Restore original), the class view and follow the teacher
 * of one exercise.
 *
 * @param {Object} args
 * @param {Object} args.tool the controller of the tool
 * @param {HTMLElement} args.region the element of the tool
 * @param {string} args.workkey
 */
const setupWork = async({tool, region, workkey}) => {
    const store = storage(`${STORE}:${window.location.pathname}${window.location.search}:${workkey}`);
    const server = (await loadMyWork()).get(workkey);
    const saved = newerCopy(store.get(), server ? {state: parseState(server.state), time: server.timemodified} : null);
    if (saved) {
        await tool.setState(saved);
    }
    const shared = work.contextid && work.share;
    const send = shared ? sharer(work.contextid, workkey, tool.original) : null;
    let following = false;
    // Keep what the tool shows as the reader's copy: in the browser, and on the server for the class view.
    const keep = () => {
        const state = tool.getState();
        if (stateText(state, tool.original)) {
            store.set(state);
        } else {
            store.remove();
        }
        if (send) {
            send(state, tool.status());
        }
    };
    tool.onChange((source) => {
        if (source === 'user' && !following) {
            keep();
        }
    });
    const bar = document.createElement('div');
    bar.className = 'cyberlab-workbar';
    region.before(bar);
    const [restoreLabel] = await getStrings([{key: 'restore', component}]);
    const restore = barButton(restoreLabel, 'restore');
    restore.addEventListener('click', async() => {
        await tool.setState(tool.original);
        keep();
    });
    bar.append(restore);
    if (work.contextid && work.view) {
        const cs = await loadClassStrings();
        const toggle = barButton(cs.classwork, 'classwork');
        bar.append(toggle);
        await classPanel(toggle, region, work.contextid, workkey, tool);
    }
    if (work.contextid && work.broadcast) {
        await broadcaster({bar, tool, contextid: work.contextid, workkey});
    } else if (work.contextid && work.follow) {
        await follower({before: region, tool, contextid: work.contextid, workkey, keep,
            setFollowing: (on) => {
                following = on;
                restore.disabled = on;
            }});
    }
};

/**
 * Show the workspace of one embed.
 *
 * @param {HTMLElement} el the .cyberlab-embed element
 * @param {number} index place of the exercise on the page
 */
const render = async(el, index) => {
    const parsed = parseConfig(el.getAttribute('data-config'));
    if (!parsed) {
        el.textContent = await getString('error_config', component);
        el.classList.add('alert', 'alert-warning');
        return;
    }
    const {config, preset} = expand(parsed);
    const texts = parsed.preset && preset ? await presetTexts(parsed.preset) : {title: '', task: ''};
    let hints = (config.hints || []).slice();
    if (preset && hints.length === 0) {
        const key = parsed.preset.replace(/-/g, '_');
        const all = Array.from({length: preset.hintCount}, (v, i) => ({key: `preset_${key}_hint${i + 1}`, component}));
        hints = await getStrings(all);
    }
    const context = {
        title: config.title || texts.title,
        task: texts.task,
        module: config.module,
        modelabel: await getString('mode_' + (config.mode || 'analyse'), component),
        hashints: hints.length > 0,
        hintslabel: await getString('hints_heading', component, hints.length),
        hints: hints.map((text, i) => ({number: i + 1, text})),
    };
    const {html, js} = await Templates.renderForPromise('filter_cyberlab/workspace', context);
    Templates.replaceNodeContents(el, html, js);
    el.setAttribute('data-cyberlab-ready', '1');
    const keys = ['fullscreen', 'exitfullscreen', 'toggletheme', 'theme_light', 'theme_dark', 'theme_contrast'];
    const [label, exitLabel, themeLabel, light, dark, contrast] = await getStrings(keys.map((key) => ({key, component})));
    const frame = el.querySelector('.cyberlab-workspace');
    const actions = frame.querySelector('[data-region="header-actions"]');
    if (actions) {
        actions.append(themeButton({root: frame, label: themeLabel, names: {'vs': light, 'vs-dark': dark, 'hc-black': contrast}}),
            fullscreenButton({root: frame, label, exitLabel}));
    } else {
        frame.querySelector('.card-body').prepend(fullscreenButton({root: frame, label, exitLabel}),
            themeButton({root: frame, label: themeLabel, names: {'vs': light, 'vs-dark': dark, 'hc-black': contrast}}));
    }
    const describe = await loadDescriber(config.module);
    const tool = el.querySelector('[data-region="tool"]');
    if (!describe) {
        tool.textContent = await getString('error_module', component, config.module);
        return;
    }
    const controller = await mount(tool, describe(config.params || {}));
    addTutor(frame, context, controller, tool);
    await setupWork({tool: controller, region: tool, workkey: workKey(index, el.getAttribute('data-config'))});
};

let tutorConfig = null;

/**
 * Mount the optional Lab Tutor character (local_labtutor) beside a CyberLab exercise.
 *
 * @param {HTMLElement} frame
 * @param {Object} context
 * @param {Object} controller
 * @param {HTMLElement} tool
 */
const addTutor = async(frame, context, controller, tool) => {
    if (!tutorConfig || !frame) {
        return;
    }
    const task = [context.title, context.task].filter(Boolean).join('\n').slice(0, 1500);
    try {
        const {mount: mountTutor} = await import('local_labtutor/avatar');
        await mountTutor(frame, {
            contextid: tutorConfig.contextid,
            kind: 'cyberlab',
            name: tutorConfig.name,
            ai: tutorConfig.ai,
            openquiz: tutorConfig.openquiz || '',
            speech: Boolean(tutorConfig.speech),
            speechlang: tutorConfig.speechlang || '',
            lang: () => context.module || 'cybersecurity',
            getTask: () => task,
            getWork: () => {
                if (!controller || typeof controller.getState !== 'function') {
                    return '';
                }
                try {
                    return JSON.stringify(controller.getState()).slice(0, 4000);
                } catch (e) {
                    return '';
                }
            },
            getProblem: () => {
                const alerts = Array.from(tool.querySelectorAll('.alert, [role="alert"]'))
                    .map((n) => n.textContent.trim())
                    .filter(Boolean);
                return alerts.join('\n').slice(0, 1000);
            },
            getOutcome: () => (tool.querySelector('.alert-danger, .text-danger') ? 'error' : ''),
        });
    } catch (e) {
        // Optional companion plugin: without local_labtutor the exercise works as before.
    }
};

/**
 * Initialise all embeds on the page.
 *
 * @param {?{contextid: number, share: boolean, view: boolean, broadcast: boolean, follow: boolean}} [settings] the
 *     page's context and what the reader may do (classes/text_filter.php)
 * @param {?Object} [tutor] Lab Tutor config (local_labtutor), null when off
 */
export const init = (settings = null, tutor = null) => {
    work = Object.assign(work, settings || {});
    tutorConfig = tutor || null;
    const all = Array.from(document.querySelectorAll('.cyberlab-embed[data-cyberlab]'));
    all.filter((el) => !el.hasAttribute('data-cyberlab-ready')).forEach((el) => {
        render(el, all.indexOf(el)).catch(Notification.exception);
    });
};
