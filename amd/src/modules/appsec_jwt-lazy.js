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
 * Weak JSON Web Tokens: alg none and a guessable secret, with the fix.
 *
 * @module     filter_cyberlab/modules/appsec_jwt-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {decodeToken, buildToken, hs256, crackSecret, serverCheck, verifiesToken} from '../lib/appsec-lazy';

/** A token the server issued to Alice, signed with a weak secret (the exercise teaches how to guess it). */
const ISSUED = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsInJvbGUiOiJ1c2VyIn0.' +
    '68dJr9xznPWcrl_-EynHMK7IKPZuToeOpN8o9_QyrpU';
const SERVER_SECRET = 'secret123';
const CODE = 'const claims = decode(token);\nif (claims.header.alg === "none") {\n    return claims.payload;\n}\n' +
    'return verifySignature(token, secret) ? claims.payload : null;';

const parse = (text) => {
    try {
        const value = JSON.parse(text);
        return value && typeof value === 'object' ? value : null;
    } catch (e) {
        return null;
    }
};

/**
 * Descriptor of the tool.
 *
 * @param {Object} p scenario params
 * @returns {Object}
 */
export const describe = (p) => {
    const issued = decodeToken(ISSUED);
    return {
        fields: [
            {name: 'issued', label: 'label_issued', type: 'textarea', value: ISSUED, readonly: true},
            {name: 'header', label: 'label_header', type: 'textarea', value: JSON.stringify(p.header || issued.header)},
            {name: 'payload', label: 'label_payload', type: 'textarea', value: JSON.stringify(p.payload || issued.payload)},
            {name: 'signing', label: 'label_signing', type: 'select', value: p.signing || 'empty', options: [
                {value: 'empty', label: 'sign_empty'}, {value: 'secret', label: 'sign_secret'}]},
            {name: 'secret', label: 'label_secret', type: 'text', value: p.secret || ''},
            {name: 'code', label: 'label_code', type: 'textarea', value: CODE},
        ],
        outputs: [
            {name: 'weak', label: 'label_weak'}, {name: 'token', label: 'label_token'}, {name: 'verdict', label: 'label_verdict'},
        ],
        keys: ['jwt_secret_found', 'jwt_secret_none', 'jwt_bad_json', 'jwt_accepted', 'jwt_rejected', 'jwt_admin',
            'verdict_accepted', 'verdict_rejected'],
        compute: async(v, t) => {
            const found = await crackSecret(ISSUED);
            const weak = found ? t('jwt_secret_found', found) : t('jwt_secret_none');
            const [header, payload] = [parse(v.header), parse(v.payload)];
            if (!header || !payload) {
                return {outputs: {weak}, status: {key: 'jwt_bad_json', ok: false}};
            }
            let signature = '';
            if (v.signing === 'secret') {
                signature = await hs256(v.secret, buildToken(header, payload, '').slice(0, -1));
            }
            const token = buildToken(header, payload, signature);
            const result = await serverCheck(token, SERVER_SECRET, verifiesToken(v.code));
            let status = {key: 'jwt_rejected', ok: true};
            if (result.accepted) {
                status = result.claims.role === 'admin' ? {key: 'jwt_admin', ok: false} : {key: 'jwt_accepted', ok: true};
            }
            return {
                outputs: {weak, token, verdict: t(result.accepted ? 'verdict_accepted' : 'verdict_rejected')},
                status,
            };
        },
    };
};
