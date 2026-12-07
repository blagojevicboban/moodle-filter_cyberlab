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

namespace filter_cyberlab\privacy;

use core_privacy\local\metadata\collection;
use core_privacy\local\request\approved_contextlist;
use core_privacy\local\request\approved_userlist;
use core_privacy\local\request\contextlist;
use core_privacy\local\request\transform;
use core_privacy\local\request\userlist;
use core_privacy\local\request\writer;

/**
 * Privacy provider: the copies of exercises the students changed, kept for the class view of the teacher.
 *
 * @package    filter_cyberlab
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class provider implements
    \core_privacy\local\metadata\provider,
    \core_privacy\local\request\core_userlist_provider,
    \core_privacy\local\request\plugin\provider {
    /** The tables with data of users: the copies of the class view and the broadcasts of follow the teacher. */
    const TABLES = ['filter_cyberlab_work', 'filter_cyberlab_live'];

    /**
     * The data kept.
     *
     * @param collection $collection
     * @return collection
     */
    public static function get_metadata(collection $collection): collection {
        $collection->add_database_table('filter_cyberlab_work', [
            'contextid' => 'privacy:metadata:work:contextid',
            'userid' => 'privacy:metadata:work:userid',
            'state' => 'privacy:metadata:work:state',
            'status' => 'privacy:metadata:work:status',
            'timemodified' => 'privacy:metadata:work:timemodified',
        ], 'privacy:metadata:work');
        $collection->add_database_table('filter_cyberlab_live', [
            'contextid' => 'privacy:metadata:live:contextid',
            'userid' => 'privacy:metadata:live:userid',
            'state' => 'privacy:metadata:live:state',
            'timemodified' => 'privacy:metadata:live:timemodified',
        ], 'privacy:metadata:live');
        return $collection;
    }

    /**
     * Contexts with copies of a user.
     *
     * @param int $userid
     * @return contextlist
     */
    public static function get_contexts_for_userid(int $userid): contextlist {
        $contextlist = new contextlist();
        foreach (self::TABLES as $table) {
            $contextlist->add_from_sql("SELECT DISTINCT contextid FROM {{$table}} WHERE userid = :userid", ['userid' => $userid]);
        }
        return $contextlist;
    }

    /**
     * Users with copies in a context.
     *
     * @param userlist $userlist
     */
    public static function get_users_in_context(userlist $userlist) {
        foreach (self::TABLES as $table) {
            $userlist->add_from_sql(
                'userid',
                "SELECT userid FROM {{$table}} WHERE contextid = :contextid",
                ['contextid' => $userlist->get_context()->id]
            );
        }
    }

    /**
     * Export the copies of a user.
     *
     * @param approved_contextlist $contextlist
     */
    public static function export_user_data(approved_contextlist $contextlist) {
        global $DB;
        $userid = $contextlist->get_user()->id;
        foreach ($contextlist->get_contexts() as $context) {
            $records = $DB->get_records(
                'filter_cyberlab_work',
                ['contextid' => $context->id, 'userid' => $userid],
                'timemodified ASC'
            );
            if (!$records) {
                continue;
            }
            $copies = array_map(fn($r) => (object) [
                'exercise' => $r->workkey,
                'state' => $r->state,
                'status' => $r->status,
                'timemodified' => transform::datetime($r->timemodified),
            ], array_values($records));
            writer::with_context($context)->export_data(
                [get_string('privacy:path', 'filter_cyberlab')],
                (object) ['copies' => $copies]
            );
        }
        // The teacher's broadcasts (follow the teacher).
        foreach ($contextlist->get_contexts() as $context) {
            $records = $DB->get_records('filter_cyberlab_live', ['contextid' => $context->id, 'userid' => $userid]);
            if ($records) {
                writer::with_context($context)->export_data(
                    [get_string('privacy:pathlive', 'filter_cyberlab')],
                    (object) ['broadcasts' => array_map(
                        fn($r) => (object) ['exercise' => $r->workkey, 'state' => $r->state,
                        'timemodified' => transform::datetime($r->timemodified)],
                        array_values($records)
                    )]
                );
            }
        }
    }

    /**
     * Delete all copies in a context.
     *
     * @param \context $context
     */
    public static function delete_data_for_all_users_in_context(\context $context) {
        global $DB;
        foreach (self::TABLES as $table) {
            $DB->delete_records($table, ['contextid' => $context->id]);
        }
    }

    /**
     * Delete the copies of a user in some contexts.
     *
     * @param approved_contextlist $contextlist
     */
    public static function delete_data_for_user(approved_contextlist $contextlist) {
        global $DB;
        $userid = $contextlist->get_user()->id;
        foreach ($contextlist->get_contexts() as $context) {
            foreach (self::TABLES as $table) {
                $DB->delete_records($table, ['contextid' => $context->id, 'userid' => $userid]);
            }
        }
    }

    /**
     * Delete the copies of some users in a context.
     *
     * @param approved_userlist $userlist
     */
    public static function delete_data_for_users(approved_userlist $userlist) {
        global $DB;
        $userids = $userlist->get_userids();
        if (!$userids) {
            return;
        }
        [$insql, $params] = $DB->get_in_or_equal($userids, SQL_PARAMS_NAMED);
        $params['contextid'] = $userlist->get_context()->id;
        foreach (self::TABLES as $table) {
            $DB->delete_records_select($table, "contextid = :contextid AND userid {$insql}", $params);
        }
    }
}
