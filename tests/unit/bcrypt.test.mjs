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
 * bcrypt against vectors from PHP's own crypt() (OpenBSD bcrypt), not from this implementation.
 *
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import {bcryptHash, bcryptDigest} from '../../amd/src/lib/bcrypt-lazy.js';

// Each produced with PHP: crypt($password, sprintf('$2a$%02d$%s', $cost, $salt)).
const VECTORS = [
    ['abc', 'aaaaaaaaaaaaaaaaaaaaaa', 4, '$2a$04$aaaaaaaaaaaaaaaaaaaaaOQqwtcpKjNy6SCsCvBuGaWDWOmKOXSmm'],
    ['qwerty123', 'qrstuvwxyzqrstuvwxyzqr', 6, '$2a$06$qrstuvwxyzqrstuvwxyzqe3Qy4VUAvcsgQGaV0n5KSM3vNbd2nU.u'],
    ['Summer2024!', 'N9qo8uLOickgx2ZMRZoMye', 10, '$2a$10$N9qo8uLOickgx2ZMRZoMyeu/zBcClcFd973UQHMK1dgFSV/HyoSpu'],
    ['', 'zzzzzzzzzzzzzzzzzzzzzz', 4, '$2a$04$zzzzzzzzzzzzzzzzzzzzzui03xBzXgofNodTRmeXjY4xrMhnsNteq'],
    ['šibica', 'zzzzzzzzzzzzzzzzzzzzyy', 4, '$2a$04$zzzzzzzzzzzzzzzzzzzzyuLcsEZAaIfm46n4rL9OPu4rE9kdPXkv6'],
];

test('bcrypt matches PHP crypt() vectors', () => {
    for (const [password, salt, cost, expected] of VECTORS) {
        assert.equal(bcryptHash(password, salt, cost), expected, `password ${JSON.stringify(password)}`);
    }
});

test('bcrypt truncates the password at 72 bytes, like real bcrypt', () => {
    const base = 'A'.repeat(72);
    const salt = 'abcdefghijklmnopqrstuv';
    assert.equal(bcryptDigest(base, salt, 4), bcryptDigest(base + 'anything else here', salt, 4));
    assert.notEqual(bcryptDigest(base, salt, 4), bcryptDigest(base.slice(0, 71) + 'B', salt, 4));
});

test('bcrypt digests differ with the salt, even for the same password and cost', () => {
    const a = bcryptDigest('dragon', 'aaaaaaaaaaaaaaaaaaaaaa', 4);
    const b = bcryptDigest('dragon', 'bbbbbbbbbbbbbbbbbbbbbb', 4);
    assert.notEqual(a, b);
});
