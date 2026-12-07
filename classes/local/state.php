<?php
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

namespace filter_cyberlab\local;

/**
 * The state of a tool as the browser sends it: the values of its fields (not the files) as a JSON object of strings
 * and booleans, at most MAX_SIZE bytes.
 *
 * @package    filter_cyberlab
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class state {
    /** Largest state kept, in bytes (the logs and lists of the tools fit in it). */
    const MAX_SIZE = 262144;

    /**
     * Check a state and return it as it is kept.
     *
     * @param string $json
     * @return string the JSON object, written again
     * @throws \invalid_parameter_exception when it is too long or not an object of field values
     */
    public static function clean(string $json): string {
        if (strlen($json) > self::MAX_SIZE) {
            throw new \invalid_parameter_exception('The state of the tool is too long');
        }
        $values = json_decode($json, true);
        if (!is_array($values) || ($values && array_is_list($values))) {
            throw new \invalid_parameter_exception('The state of the tool is not an object');
        }
        $out = [];
        foreach ($values as $name => $value) {
            if (!preg_match('/^[a-z][a-z0-9_]{0,39}$/i', (string) $name) || !(is_string($value) || is_bool($value))) {
                throw new \invalid_parameter_exception('Bad field in the state of the tool');
            }
            $out[$name] = $value;
        }
        return json_encode((object) $out, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    }
}
