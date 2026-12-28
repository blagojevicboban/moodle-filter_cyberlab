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
 * Introduction to information security tools: attack phase mapping and CERT incident report.
 *
 * @module     filter_cyberlab/modules/intro_tools-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {ATTACK_CARDS, gradePhases, validateCertReport} from '../lib/intro-lazy';
import {lineField, textField, selectField, output} from './fields-lazy';

const CERT_CATEGORIES = [
    ['', 'cert_cat_none'],
    ['phishing_malware', 'cert_cat_phishing_malware'],
    ['ddos', 'cert_cat_ddos'],
    ['defacement', 'cert_cat_defacement'],
    ['policy', 'cert_cat_policy'],
];

const phasesTool = (p) => ({
    fields: [
        textField(p, 'answers', 'label_phases_answers', 'A1=\nA2=\nA3=\nA4=\nA5='),
    ],
    outputs: [
        output('cards', 'label_phases_cards'),
        output('score', 'label_result'),
    ],
    keys: ['phases_ok', 'phases_partial', ...ATTACK_CARDS.map((c) => `phases_card_${c.id.toLowerCase()}`)],
    compute: (v, t) => {
        const cards = ATTACK_CARDS.map((c) => `${c.id}: ${t('phases_card_' + c.id.toLowerCase())}`).join('\n');
        const res = gradePhases(v.answers);
        return {
            outputs: {cards, score: res.details.join('\n')},
            status: {key: res.ok ? 'phases_ok' : 'phases_partial',
                a: {correct: res.correct, total: res.total}, ok: res.ok},
        };
    },
});

/** The label of each part of the report. */
const CERT_PARTS = {category: 'label_cert_category', timestamp: 'label_cert_time', impact: 'label_cert_impact',
    measures: 'label_cert_measures'};

const certReportTool = (p) => ({
    fields: [
        selectField(p, 'category', 'label_cert_category', CERT_CATEGORIES),
        lineField(p, 'timestamp', 'label_cert_time', ''),
        lineField(p, 'impact', 'label_cert_impact', ''),
        textField(p, 'measures', 'label_cert_measures', ''),
    ],
    outputs: [output('summary', 'label_cert_summary')],
    keys: ['cert_ok', 'cert_incomplete'],
    compute: (v, t) => {
        const res = validateCertReport(v);
        const category = CERT_CATEGORIES.find(([value]) => value && value === v.category);
        const missing = res.missing.map((part) => t(CERT_PARTS[part])).join(', ');
        const summary = [
            ...Object.keys(CERT_PARTS).map((part) => {
                const value = part === 'category' ? category && t(category[1]) : String(v[part] || '').trim();
                return `${t(CERT_PARTS[part])}: ${value || '-'}`;
            }),
            '',
            res.ok ? t('cert_ok') : t('cert_incomplete', missing),
        ].join('\n');
        return {
            outputs: {summary},
            status: {key: res.ok ? 'cert_ok' : 'cert_incomplete', a: missing, ok: res.ok},
        };
    },
});

/** Intro security tools, by tool name. */
export const TOOLS = {'attack_phases': phasesTool, 'cert_report': certReportTool};
