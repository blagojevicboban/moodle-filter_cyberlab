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
 * CyberLab security laboratory filter.
 *
 * @package    filter_cyberlab
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

namespace filter_cyberlab;

/**
 * Turns embedded CyberLab exercises (data-cyberlab) into live security exercises.
 *
 * @package    filter_cyberlab
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class text_filter extends \core_filters\text_filter {
    /** @var \WeakMap|null Tracks Moodle page objects where the viewer AMD call has already been queued. */
    private static ?\WeakMap $loadedpages = null;

    /**
     * Load the CyberLab viewer AMD module when the text contains an embedded exercise.
     *
     * @param string $text
     * @param array $options
     * @return string
     */
    public function filter($text, array $options = []) {
        global $PAGE;
        if (!is_string($text) || strpos($text, 'data-cyberlab') === false) {
            return $text;
        }
        if (self::$loadedpages === null) {
            self::$loadedpages = new \WeakMap();
        }
        if (isset(self::$loadedpages[$PAGE])) {
            return $text;
        }
        self::$loadedpages[$PAGE] = true;
        // The class view: students send their changed copies of the exercises, teachers see the copies of the class.
        $context = $PAGE->context;
        $work = ['contextid' => $context->id, 'share' => false, 'view' => false, 'broadcast' => false, 'follow' => false];
        if (isloggedin() && !isguestuser() && $context->get_course_context(false)) {
            $work['share'] = has_capability('filter/cyberlab:sharework', $context);
            $work['view'] = has_capability('filter/cyberlab:viewclasswork', $context);
            // Follow the teacher: the teacher broadcasts, everyone else who is logged in may follow.
            $work['broadcast'] = has_capability('filter/cyberlab:broadcast', $context);
            $work['follow'] = !$work['broadcast'];
        }
        // The tutor character (local_labtutor, optional): null when the plugin is missing or off on this page.
        $tutor = class_exists('\\local_labtutor\\local\\tutor') ? \local_labtutor\local\tutor::config($context) : null;
        $PAGE->requires->js_call_amd('filter_cyberlab/viewer', 'init', [$work, $tutor]);
        return $text;
    }
}
