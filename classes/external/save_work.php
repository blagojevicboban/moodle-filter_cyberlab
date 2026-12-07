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

namespace filter_cyberlab\external;

use core_external\external_api;
use core_external\external_function_parameters;
use core_external\external_single_structure;
use core_external\external_value;
use filter_cyberlab\local\state;

/**
 * Keep the student's copy of an exercise (the values of the fields of its tool) and its status line, so the teacher
 * sees it in the class view. An empty state (back to the original) removes the copy.
 *
 * @package    filter_cyberlab
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class save_work extends external_api {
    /** Statuses that are kept: the status line is green (ok), red (bad), or there is none (empty). */
    const STATUSES = ['', 'ok', 'bad'];

    /**
     * Parameters.
     *
     * @return external_function_parameters
     */
    public static function execute_parameters(): external_function_parameters {
        return new external_function_parameters([
            'contextid' => new external_value(PARAM_INT, 'Context of the page with the exercise'),
            'workkey' => new external_value(PARAM_ALPHANUMEXT, 'Which exercise of the page'),
            'state' => new external_value(PARAM_RAW, 'The values of the fields as JSON, empty to remove the copy'),
            'status' => new external_value(PARAM_ALPHA, 'The status line: ok, bad, or empty', VALUE_DEFAULT, ''),
        ]);
    }

    /**
     * Keep or remove the copy.
     *
     * @param int $contextid
     * @param string $workkey
     * @param string $state
     * @param string $status
     * @return array
     */
    public static function execute(int $contextid, string $workkey, string $state, string $status = ''): array {
        global $DB, $USER;
        $params = self::validate_parameters(
            self::execute_parameters(),
            ['contextid' => $contextid, 'workkey' => $workkey, 'state' => $state, 'status' => $status]
        );
        $context = \context::instance_by_id($params['contextid']);
        self::validate_context($context);
        require_capability('filter/cyberlab:sharework', $context);
        $where = ['contextid' => $context->id, 'workkey' => substr($params['workkey'], 0, 64), 'userid' => $USER->id];
        if (trim($params['state']) === '') {
            $DB->delete_records('filter_cyberlab_work', $where);
            return ['saved' => false];
        }
        $json = state::clean($params['state']);
        $status = in_array($params['status'], self::STATUSES, true) ? $params['status'] : '';
        $record = $DB->get_record('filter_cyberlab_work', $where);
        if ($record) {
            $record->state = $json;
            $record->status = $status;
            $record->timemodified = time();
            $DB->update_record('filter_cyberlab_work', $record);
        } else {
            $DB->insert_record('filter_cyberlab_work', (object) ($where + ['state' => $json, 'status' => $status,
                'timemodified' => time()]));
        }
        return ['saved' => true];
    }

    /**
     * What is returned.
     *
     * @return external_single_structure
     */
    public static function execute_returns(): external_single_structure {
        return new external_single_structure([
            'saved' => new external_value(PARAM_BOOL, 'True when the copy is kept, false when it was removed'),
        ]);
    }
}
