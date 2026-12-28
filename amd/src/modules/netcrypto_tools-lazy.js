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
 * Network cryptography tools: WEP repeated IV, WPA2 4-way handshake cracking, and TLS 1.3 handshake.
 *
 * @module     filter_cyberlab/modules/netcrypto_tools-lazy
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import {wepReuse, wepCribDrag, wpa2Mic, wpa2Crack, tls13Handshake, hex} from '../lib/netcrypto-lazy';
import {lineField, numberField, selectField, checkField, output, failed} from './fields-lazy';

const TLS_CERTS = [
    ['valid', 'pki_sample_valid'],
    ['expired', 'pki_sample_expired'],
    ['revoked', 'pki_sample_revoked'],
    ['fake', 'pki_sample_fake'],
];

const wepTool = (p) => ({
    fields: [
        lineField(p, 'key', 'label_key', 'wep-secret'),
        lineField(p, 'iv', 'label_wep_iv', '1a2b3c'),
        lineField(p, 'first', 'label_message_a', 'GET /grades.html HTTP/1.1'),
        lineField(p, 'second', 'label_message_b', 'POST /login user=admin   '),
        lineField(p, 'crib', 'label_crib', ''),
    ],
    outputs: [
        output('frames', 'label_wep_frames'),
        output('matches', 'label_crib_matches'),
    ],
    keys: ['wep_bad_iv', 'wep_crib_hint', 'wep_crib_found', 'wep_crib_none'],
    compute: (v) => {
        const res = wepReuse(v.key, v.iv, v.first, v.second);
        if (!res) {
            return failed('wep_bad_iv');
        }
        const frames = [
            `IV (reused): ${v.iv}`,
            `Frame 1 (C1): ${hex(res.c1)}`,
            `Frame 2 (C2): ${hex(res.c2)}`,
            `C1 XOR C2:    ${hex(res.xor)}`,
        ].join('\n');
        const crib = String(v.crib || '');
        if (!crib) {
            return {outputs: {frames, matches: ''}, status: {key: 'wep_crib_hint', ok: true}};
        }
        const hits = wepCribDrag(res.xor, crib);
        const matches = hits.map((h) => `[+${h.offset}] ${h.text}`).join('\n');
        return {
            outputs: {frames, matches},
            status: {key: hits.length ? 'wep_crib_found' : 'wep_crib_none', a: hits.length, ok: hits.length > 0},
        };
    },
});

const wpa2Tool = (p) => ({
    fields: [
        lineField(p, 'ssid', 'label_wpa2_ssid', 'SchoolLab-WiFi'),
        lineField(p, 'password', 'label_wpa2_target', 'summer'),
        lineField(p, 'guess', 'label_wpa2_guess', ''),
        checkField(p, 'runDict', 'label_wpa2_rundict', false),
    ],
    outputs: [
        output('handshake', 'label_wpa2_handshake'),
        output('result', 'label_result'),
    ],
    keys: ['wpa2_cracked', 'wpa2_not_found', 'wpa2_guess_ok', 'wpa2_guess_bad', 'wpa2_captured'],
    compute: (v) => {
        const hs = {
            ssid: v.ssid || 'SchoolLab-WiFi',
            apMac: '00:11:22:33:44:55',
            staMac: 'aa:bb:cc:dd:ee:ff',
            anonce: '4f8a1c92e03b7714a2d5c1e89012ab34',
            snonce: '9d21f047bc831105e6a4f3b21877cd90',
        };
        const target = wpa2Mic(v.password || 'summer', hs);
        hs.mic = target.mic;
        const handshake = [
            `SSID:   ${hs.ssid}`,
            `AP MAC: ${hs.apMac}  |  STA MAC: ${hs.staMac}`,
            `M1 (AP -> STA): ANonce = ${hs.anonce}`,
            `M2 (STA -> AP): SNonce = ${hs.snonce}, MIC = ${hs.mic}`,
            `M3 (AP -> STA): Install PTK + GTK`,
            `M4 (STA -> AP): ACK`,
        ].join('\n');
        if (v.runDict) {
            const cracked = wpa2Crack(hs);
            return {
                outputs: {handshake, result: cracked.found ? `Passphrase: ${cracked.found} (${cracked.tried} tries)` : '-'},
                status: cracked.found ?
                    {key: 'wpa2_cracked', a: {password: cracked.found, tried: cracked.tried}, ok: true} :
                    {key: 'wpa2_not_found', a: cracked.tried, ok: false},
            };
        }
        if (v.guess) {
            const ok = wpa2Mic(v.guess, hs).mic === hs.mic;
            return {
                outputs: {handshake, result: `MIC(${v.guess}) = ${wpa2Mic(v.guess, hs).mic}`},
                status: {key: ok ? 'wpa2_guess_ok' : 'wpa2_guess_bad', ok},
            };
        }
        return {outputs: {handshake, result: ''}, status: {key: 'wpa2_captured', ok: true}};
    },
});

const tlsTool = (p) => ({
    fields: [
        lineField(p, 'host', 'label_host', 'portal.school.example'),
        selectField(p, 'cert', 'label_pki_sample', TLS_CERTS),
        numberField(p, 'a', 'label_secret_a', p.a || 19),
        numberField(p, 'b', 'label_secret_b', p.b || 37),
    ],
    outputs: [
        output('trace', 'label_tls_trace'),
        output('session', 'label_tls_session'),
    ],
    keys: ['tls_ok', 'tls_failed', 'pki_issue_host', 'pki_issue_expired', 'pki_issue_selfsigned', 'pki_issue_untrusted_ca',
        'pki_issue_revoked', 'pki_issue_weak_sig'],
    compute: (v, t) => {
        const res = tls13Handshake({host: v.host, certSample: v.cert, clientSecret: v.a, serverSecret: v.b});
        return {
            outputs: {trace: res.steps.join('\n'), session: res.sessionKey || '-'},
            status: res.ok ?
                {key: 'tls_ok', ok: true} :
                {key: 'tls_failed', a: res.issues.map((code) => t('pki_issue_' + code)).join('; '), ok: false},
        };
    },
});

/** Network crypto tools, by tool name. */
export const TOOLS = {wep: wepTool, wpa2: wpa2Tool, tls: tlsTool};
