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
 * Introduction to information security: attack lifecycle mapping (kill chain / ATT&CK) and CERT incident report.
 *
 * Pure functions.
 *
 * @module     filter_cyberlab/lib/intro-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

/** Canonical five attack phases. */
export const PHASES = ['recon', 'scan', 'access', 'persist', 'cover'];

/** Attacker action cards to map to phases; the text of a card is the string phases_card_<id>. */
export const ATTACK_CARDS = [
    {id: 'A1', phase: 'recon'},
    {id: 'A2', phase: 'scan'},
    {id: 'A3', phase: 'access'},
    {id: 'A4', phase: 'persist'},
    {id: 'A5', phase: 'cover'},
];

/**
 * Grade a mapping of action cards to phases ("A1=recon, A2=scan, ...").
 *
 * @param {string} answerText
 * @returns {{ok: boolean, correct: number, total: number, details: string[]}}
 */
export const gradePhases = (answerText) => {
    const map = {};
    String(answerText || '').split(/[\n,;]+/).forEach((part) => {
        const m = part.trim().match(/^([a-z0-9]+)\s*[:=]\s*([a-z]+)$/i);
        if (m) {
            map[m[1].toUpperCase()] = m[2].toLowerCase();
        }
    });
    let correct = 0;
    const details = ATTACK_CARDS.map((c) => {
        const got = map[c.id] || '-';
        const ok = got === c.phase;
        if (ok) {
            correct++;
        }
        return `${c.id}: ${got} -> ${ok ? 'OK' : 'X'}`;
    });
    return {ok: correct === ATTACK_CARDS.length, correct, total: ATTACK_CARDS.length, details};
};

/**
 * Validate a simulated National CERT incident report for the phishing + trojan scenario.
 *
 * @param {Object} form {category, timestamp, impact, measures}
 * @returns {{ok: boolean, missing: string[]}}
 */
export const validateCertReport = (form) => {
    const missing = [];
    const cat = String(form.category || '').trim().toLowerCase();
    if (!['phishing', 'malware', 'phishing_malware'].includes(cat)) {
        missing.push('category');
    }
    const ts = String(form.timestamp || '').trim();
    if (!/\d{4}-\d{2}-\d{2}/.test(ts)) {
        missing.push('timestamp');
    }
    const impact = String(form.impact || '').trim();
    if (impact.length < 10) {
        missing.push('impact');
    }
    const measures = String(form.measures || '').trim().toLowerCase();
    const hasIsolate = /isolat|disconnect|network|iskljuc|izol|mrez|password|lozink|reset/.test(measures);
    if (measures.length < 10 || !hasIsolate) {
        missing.push('measures');
    }
    return {ok: missing.length === 0, missing};
};
