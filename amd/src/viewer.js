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
 * Thin entry point for CyberLab: loads the viewer runtime only when a CyberLab embed is present on the page.
 *
 * @module     filter_cyberlab/viewer
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

/**
 * Initialise all CyberLab embeds on the page.
 *
 * @param {?{contextid: number, share: boolean, view: boolean, broadcast: boolean, follow: boolean}} [settings]
 * @param {?Object} [tutor] Lab Tutor config (local_labtutor), null when off
 */
export const init = (settings = null, tutor = null) => {
    if (!document.querySelector('.cyberlab-embed[data-cyberlab]:not([data-cyberlab-ready])')) {
        return;
    }
    import('filter_cyberlab/viewer-lazy').then((mod) => {
        mod.init(settings, tutor);
        return null;
    }).catch(() => null);
};
