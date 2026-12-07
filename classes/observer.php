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

/**
 * Observer of filter_cyberlab.
 *
 * @package    filter_cyberlab
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

namespace filter_cyberlab;

/**
 * Removes the saved copies and the broadcasts of the exercises when their activity, course or user is deleted.
 *
 * @package    filter_cyberlab
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class observer {
    /** The tables with data of users. */
    const TABLES = ['filter_cyberlab_work', 'filter_cyberlab_live'];

    /**
     * An activity was deleted: the copies of its page go too.
     *
     * @param \core\event\course_module_deleted $event
     */
    public static function course_module_deleted(\core\event\course_module_deleted $event): void {
        global $DB;
        foreach (self::TABLES as $table) {
            $DB->delete_records($table, ['contextid' => $event->contextid]);
        }
    }

    /**
     * A course was deleted: the copies of its pages whose contexts are gone.
     *
     * @param \core\event\course_deleted $event
     */
    public static function course_deleted(\core\event\course_deleted $event): void {
        global $DB;
        foreach (self::TABLES as $table) {
            $DB->delete_records_select($table, "NOT EXISTS (SELECT 1 FROM {context} c WHERE c.id = {{$table}}.contextid)");
        }
    }

    /**
     * A user was deleted: their copies go too.
     *
     * @param \core\event\user_deleted $event
     */
    public static function user_deleted(\core\event\user_deleted $event): void {
        global $DB;
        foreach (self::TABLES as $table) {
            $DB->delete_records($table, ['userid' => $event->objectid]);
        }
    }
}
