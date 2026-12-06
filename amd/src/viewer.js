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
 * Viewer of CyberLab exercises: finds embedded scenarios and shows the workspace frame.
 *
 * Phase 0: the frame (task, mode, hints). The interactive modules plug into it in later phases.
 *
 * @module     filter_cyberlab/viewer
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import Templates from 'core/templates';
import Notification from 'core/notification';
import {getString, getStrings} from 'core/str';
import {parseConfig} from './schema';
import {expand} from './presets';
import {mount} from './modules/tool';
import {fullscreenButton} from './fullscreen';
import {themeButton} from './theme';
import {describe as describeClassic} from './modules/crypto_classic';
import {describe as describeModern} from './modules/crypto_modern';
import {describe as describePassword} from './modules/password_lab';
import {describe as describeSqli} from './modules/appsec_sqli';
import {describe as describeXss} from './modules/appsec_xss';
import {describe as describeJwt} from './modules/appsec_jwt';
import {describe as describeIdor} from './modules/appsec_idor';
import {describe as describeCookies} from './modules/appsec_cookies';
import {describe as describeLogs} from './modules/forensics_logs';
import {describe as describeHeaders} from './modules/forensics_headers';
import {describe as describePhishing} from './modules/phishing_lab';

const component = 'filter_cyberlab';

/** The modules of the exercises, by the module name of the scenario. */
const DESCRIBERS = {
    'crypto_classic': describeClassic,
    'crypto_modern': describeModern,
    'password_lab': describePassword,
    'appsec_sqli': describeSqli,
    'appsec_xss': describeXss,
    'appsec_jwt': describeJwt,
    'appsec_idor': describeIdor,
    'appsec_cookies': describeCookies,
    'forensics_logs': describeLogs,
    'forensics_headers': describeHeaders,
    'phishing_lab': describePhishing,
};

/**
 * Title, task and hints of a preset exercise from the language files.
 *
 * @param {string} id preset id
 * @returns {Promise<{title: string, task: string, hints: string[]}>}
 */
const presetTexts = async(id) => {
    const key = id.replace(/-/g, '_');
    const keys = ['title', 'task'];
    const loaded = await getStrings(keys.map((k) => ({key: `preset_${key}_${k}`, component})));
    return {title: loaded[0], task: loaded[1]};
};

/**
 * Show the workspace of one embed.
 *
 * @param {HTMLElement} el the .cyberlab-embed element
 */
const render = async(el) => {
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
        hints: hints.map((text, i) => ({number: i + 1, text})),
    };
    const {html, js} = await Templates.renderForPromise('filter_cyberlab/workspace', context);
    Templates.replaceNodeContents(el, html, js);
    el.setAttribute('data-cyberlab-ready', '1');
    const keys = ['fullscreen', 'exitfullscreen', 'toggletheme', 'theme_light', 'theme_dark', 'theme_contrast'];
    const [label, exitLabel, themeLabel, light, dark, contrast] = await getStrings(keys.map((key) => ({key, component})));
    const frame = el.querySelector('.cyberlab-workspace');
    frame.querySelector('.card-body').prepend(fullscreenButton({root: frame, label, exitLabel}),
        themeButton({root: frame, label: themeLabel, names: {'vs': light, 'vs-dark': dark, 'hc-black': contrast}}));
    const describe = DESCRIBERS[config.module];
    const tool = el.querySelector('[data-region="tool"]');
    if (!describe) {
        tool.textContent = await getString('error_module', component, config.module);
        return;
    }
    await mount(tool, describe(config.params || {}));
};

/**
 * Initialise all embeds on the page.
 */
export const init = () => {
    document.querySelectorAll('.cyberlab-embed[data-cyberlab]:not([data-cyberlab-ready])').forEach((el) => {
        render(el).catch(Notification.exception);
    });
};
