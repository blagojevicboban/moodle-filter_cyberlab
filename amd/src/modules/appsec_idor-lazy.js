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
 * Insecure direct object reference: reading another user invoice, with the ownership check.
 *
 * @module     filter_cyberlab/modules/appsec_idor-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {fetchInvoice, checksOwner} from '../lib/appsec-lazy';

const CODE = 'const invoice = db.invoices.find((i) => i.id === id);\nreturn invoice;';

/**
 * Descriptor of the tool.
 *
 * @param {Object} p scenario params
 * @returns {Object}
 */
export const describe = (p) => ({
    fields: [
        {name: 'user', label: 'label_user', type: 'select', value: p.user || 'alice', options: [
            {value: 'alice', label: 'user_alice'}, {value: 'bob', label: 'user_bob'}]},
        {name: 'id', label: 'label_invoice', type: 'number', value: p.id === undefined ? 101 : p.id},
        {name: 'code', label: 'label_code', type: 'textarea', value: CODE},
    ],
    outputs: [{name: 'response', label: 'label_response'}],
    keys: ['idor_leak', 'idor_blocked', 'idor_notfound'],
    compute: (v) => {
        const patched = checksOwner(v.code);
        const id = parseInt(v.id, 10);
        const r = fetchInvoice(v.user, id, patched);
        const leak = r.status === 200 && r.body.owner !== v.user;
        let status = null;
        if (leak) {
            status = {key: 'idor_leak', ok: false};
        } else if (r.status === 403) {
            status = {key: 'idor_blocked', ok: true};
        } else if (r.status === 404) {
            status = {key: 'idor_notfound', ok: true};
        }
        const body = r.body ? JSON.stringify(r.body) : '';
        return {outputs: {response: `GET /invoice/${id}  (${v.user})\nHTTP ${r.status}\n${body}`}, status};
    },
});
