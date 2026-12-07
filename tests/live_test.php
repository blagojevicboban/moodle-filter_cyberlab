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

namespace filter_cyberlab;

use core_privacy\local\request\approved_contextlist;
use core_privacy\local\request\writer;
use filter_cyberlab\external\live;
use filter_cyberlab\privacy\provider;

/**
 * Unit tests of follow the teacher: the teacher broadcasts, students follow (only a teacher of their groups in separate
 * groups), unchanged broadcasts are small, the end and the cleanup remove the broadcast, and the privacy API.
 *
 * @package    filter_cyberlab
 * @category   test
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @covers     \filter_cyberlab\external\live
 * @covers     \filter_cyberlab\privacy\provider
 */
final class live_test extends \advanced_testcase {
    /**
     * A course with a page (groupmode given), a teacher and a student.
     *
     * @param int $groupmode
     * @return array [context of the page, teacher, student, course]
     */
    protected function setup_course(int $groupmode = NOGROUPS): array {
        $gen = $this->getDataGenerator();
        $course = $gen->create_course(['groupmode' => $groupmode]);
        $page = $gen->create_module('page', ['course' => $course->id]);
        $teacher = $gen->create_and_enrol($course, 'teacher', ['firstname' => 'Vera', 'lastname' => 'Nastavnik']);
        $student = $gen->create_and_enrol($course, 'student');
        return [\context_module::instance($page->cmid), $teacher, $student, $course];
    }

    public function test_broadcast_follow_unchanged_and_end(): void {
        $this->resetAfterTest();
        [$context, $teacher, $student] = $this->setup_course();
        $this->setUser($student);
        $this->assertFalse(live::get($context->id, 'w1')['live']);
        $this->setUser($teacher);
        $this->assertSame(1, live::publish($context->id, 'w1', '{"shift":"1"}')['seq']);
        $this->assertSame(2, live::publish($context->id, 'w1', '{"shift":"2"}')['seq']);
        $this->setUser($student);
        $got = live::get($context->id, 'w1', 0, true);
        $this->assertTrue($got['live']);
        $this->assertSame(['{"shift":"2"}', 2, 'Vera Nastavnik'], [$got['state'], $got['seq'], $got['teacher']]);
        // Nothing new since seq 2: a small answer.
        $same = live::get($context->id, 'w1', 2, true);
        $this->assertTrue($same['unchanged']);
        $this->assertSame('', $same['state']);
        // Another exercise of the page is not broadcast.
        $this->assertFalse(live::get($context->id, 'w2')['live']);
        $this->setUser($teacher);
        $this->assertSame(0, live::publish($context->id, 'w1', '', true)['seq']);
        $this->setUser($student);
        $this->assertFalse(live::get($context->id, 'w1')['live']);
    }

    public function test_students_cannot_broadcast(): void {
        $this->resetAfterTest();
        [$context, , $student] = $this->setup_course();
        $this->setUser($student);
        $this->expectException(\required_capability_exception::class);
        live::publish($context->id, 'w1', 'x');
    }

    public function test_separate_groups_and_followers(): void {
        global $DB;
        $this->resetAfterTest();
        [$context, $teacher, $student, $course] = $this->setup_course(SEPARATEGROUPS);
        $gen = $this->getDataGenerator();
        $mine = $gen->create_group(['courseid' => $course->id]);
        $other = $gen->create_group(['courseid' => $course->id]);
        $gen->create_group_member(['groupid' => $other->id, 'userid' => $teacher->id]);
        $gen->create_group_member(['groupid' => $mine->id, 'userid' => $student->id]);
        // Non-editing teachers do not see all groups.
        $this->setUser($teacher);
        live::publish($context->id, 'w1', '{}');
        $this->setUser($student);
        $this->assertFalse(live::get($context->id, 'w1')['live'], 'a teacher of another group');
        $gen->create_group_member(['groupid' => $mine->id, 'userid' => $teacher->id]);
        $this->assertTrue(live::get($context->id, 'w1')['live'], 'the teacher of the student\'s group');
        // Polls of followers in the minute before give the followers.
        $DB->set_field('filter_cyberlab_live', 'followminute', intdiv(time(), 60) - 1);
        $DB->set_field('filter_cyberlab_live', 'followcount', 2 * live::POLLS_PER_MINUTE);
        live::get($context->id, 'w1', 0, true);
        $this->setUser($teacher);
        $this->assertSame(2, live::publish($context->id, 'w1', '{"a":"y"}')['followers']);
    }

    public function test_cleanup_and_privacy(): void {
        global $DB;
        $this->resetAfterTest();
        [$context, $teacher] = $this->setup_course();
        $this->setUser($teacher);
        live::publish($context->id, 'w1', '{"a":"old"}');
        live::publish($context->id, 'w2', '{"a":"new"}');
        $list = new approved_contextlist($teacher, 'filter_cyberlab', [$context->id]);
        provider::export_user_data($list);
        $data = writer::with_context($context)->get_data([get_string('privacy:pathlive', 'filter_cyberlab')]);
        $this->assertCount(2, $data->broadcasts);
        $DB->set_field('filter_cyberlab_live', 'timemodified', time() - live::ALIVE - 10, ['workkey' => 'w1']);
        (new \filter_cyberlab\task\cleanup_work())->execute();
        $this->assertSame(['w2'], array_values($DB->get_fieldset_select('filter_cyberlab_live', 'workkey', '1 = 1')));
        provider::delete_data_for_user($list);
        $this->assertSame(0, $DB->count_records('filter_cyberlab_live'));
    }
}
