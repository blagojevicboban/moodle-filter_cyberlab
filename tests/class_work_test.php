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
use core_privacy\local\request\approved_userlist;
use core_privacy\local\request\userlist;
use core_privacy\local\request\writer;
use filter_cyberlab\external\get_class_work;
use filter_cyberlab\external\save_work;
use filter_cyberlab\privacy\provider;

/**
 * Unit tests of the class view: students keep their copies, teachers see them (only their groups in separate groups),
 * students cannot see the class, and the privacy API exports and deletes the copies.
 *
 * @package    filter_cyberlab
 * @category   test
 * @copyright  2026 Boban Blagojević
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 * @covers     \filter_cyberlab\external\save_work
 * @covers     \filter_cyberlab\external\get_class_work
 * @covers     \filter_cyberlab\privacy\provider
 */
final class class_work_test extends \advanced_testcase {
    /** A state of a tool as the browser sends it. */
    const STATE = '{"text":"KHOOR","shift":"3","decrypt":true}';

    /**
     * A course with a page, a teacher and two students.
     *
     * @return array [context of the page, teacher, student 1, student 2, course]
     */
    protected function setup_course(): array {
        $gen = $this->getDataGenerator();
        $course = $gen->create_course();
        $page = $gen->create_module('page', ['course' => $course->id]);
        $teacher = $gen->create_and_enrol($course, 'editingteacher');
        $s1 = $gen->create_and_enrol($course, 'student', ['firstname' => 'Ana']);
        $s2 = $gen->create_and_enrol($course, 'student', ['firstname' => 'Milan']);
        return [\context_module::instance($page->cmid), $teacher, $s1, $s2, $course];
    }

    public function test_students_save_and_teachers_see(): void {
        $this->resetAfterTest();
        [$context, $teacher, $s1, $s2] = $this->setup_course();
        $this->setUser($s1);
        $this->assertTrue(save_work::execute($context->id, 'wabc', self::STATE)['saved']);
        // A second save replaces the copy, with the result of the run.
        save_work::execute($context->id, 'wabc', self::STATE, 'ok');
        $this->setUser($s2);
        save_work::execute($context->id, 'wabc', self::STATE);
        save_work::execute($context->id, 'wother', self::STATE);
        $this->setUser($teacher);
        $copies = get_class_work::execute($context->id, 'wabc')['copies'];
        $this->assertCount(2, $copies);
        $this->assertEqualsCanonicalizing([$s1->id, $s2->id], array_column($copies, 'userid'));
        $this->assertSame(self::STATE, $copies[0]['state']);
        $byuser = array_column($copies, 'status', 'userid');
        $this->assertSame('ok', $byuser[$s1->id]);
        $this->assertSame('', $byuser[$s2->id]);
        // Both students started; the teacher is not a student.
        $this->assertSame([], get_class_work::execute($context->id, 'wabc')['notstarted']);
        // Back to the original: the copy is removed.
        $this->setUser($s1);
        $this->assertFalse(save_work::execute($context->id, 'wabc', '')['saved']);
        $this->setUser($teacher);
        $this->assertCount(1, get_class_work::execute($context->id, 'wabc')['copies']);
    }

    public function test_students_who_have_not_started(): void {
        $this->resetAfterTest();
        [$context, $teacher, $s1, $s2, $course] = $this->setup_course();
        $gen = $this->getDataGenerator();
        // A suspended student is not counted.
        $gen->create_and_enrol($course, 'student', [], 'manual', 0, 0, ENROL_USER_SUSPENDED);
        $this->setUser($s1);
        save_work::execute($context->id, 'wabc', self::STATE);
        $this->setUser($teacher);
        $result = get_class_work::execute($context->id, 'wabc');
        $this->assertSame([(int) $s1->id], array_column($result['copies'], 'userid'));
        $this->assertSame([['userid' => (int) $s2->id, 'fullname' => fullname($s2)]], $result['notstarted']);
        // Another exercise of the page: nobody started it.
        $this->assertEqualsCanonicalizing(
            [(int) $s1->id, (int) $s2->id],
            array_column(get_class_work::execute($context->id, 'wother')['notstarted'], 'userid')
        );
        // The result passes the declared structure.
        $this->assertSame(
            $result,
            \core_external\external_api::clean_returnvalue(get_class_work::execute_returns(), $result)
        );
    }

    public function test_students_cannot_see_the_class_and_bad_states_are_refused(): void {
        $this->resetAfterTest();
        [$context, , $s1] = $this->setup_course();
        $this->setUser($s1);
        // An unknown status is kept as none.
        save_work::execute($context->id, 'wabc', self::STATE, 'weird');
        $this->assertSame('', $GLOBALS['DB']->get_field('filter_cyberlab_work', 'status', ['userid' => $s1->id]));
        try {
            save_work::execute($context->id, 'wabc', '[1, 2]');
            $this->fail('A state that is not an object was kept');
        } catch (\invalid_parameter_exception $e) {
            $this->assertStringContainsString('not an object', $e->getMessage());
        }
        try {
            save_work::execute($context->id, 'wabc', '{"a": {"b": 1}}');
            $this->fail('A state with a field that is not a value was kept');
        } catch (\invalid_parameter_exception $e) {
            $this->assertStringContainsString('Bad field', $e->getMessage());
        }
        $this->expectException(\required_capability_exception::class);
        get_class_work::execute($context->id, 'wabc');
    }

    public function test_copies_have_a_size_limit(): void {
        $this->resetAfterTest();
        [$context, , $s1] = $this->setup_course();
        $this->setUser($s1);
        // The largest state is kept, written again as it is kept.
        $text = str_repeat('x', \filter_cyberlab\local\state::MAX_SIZE - 11);
        $largest = json_encode(['text' => $text]);
        $this->assertSame(\filter_cyberlab\local\state::MAX_SIZE, strlen($largest));
        $this->assertTrue(save_work::execute($context->id, 'wabc', $largest)['saved']);
        try {
            save_work::execute($context->id, 'wabc', json_encode(['text' => $text . 'x']));
            $this->fail('A state that is too long was kept');
        } catch (\invalid_parameter_exception $e) {
            $this->assertStringContainsString('too long', $e->getMessage());
        }
        $this->assertSame($largest, $GLOBALS['DB']->get_field('filter_cyberlab_work', 'state', ['userid' => $s1->id]));
    }

    public function test_separate_groups(): void {
        $this->resetAfterTest();
        [$context, , $s1, $s2, $course] = $this->setup_course();
        $gen = $this->getDataGenerator();
        $DB = $GLOBALS['DB'];
        $DB->set_field('course', 'groupmode', SEPARATEGROUPS, ['id' => $course->id]);
        $DB->set_field('course', 'groupmodeforce', 1, ['id' => $course->id]);
        $teacher = $gen->create_and_enrol($course, 'teacher');
        $group = $gen->create_group(['courseid' => $course->id]);
        $gen->create_group_member(['groupid' => $group->id, 'userid' => $teacher->id]);
        $gen->create_group_member(['groupid' => $group->id, 'userid' => $s1->id]);
        foreach ([$s1, $s2] as $s) {
            $this->setUser($s);
            save_work::execute($context->id, 'wabc', self::STATE);
        }
        // A teacher without "access all groups" sees only the students of their group.
        assign_capability(
            'moodle/site:accessallgroups',
            CAP_PROHIBIT,
            $DB->get_field('role', 'id', ['shortname' => 'teacher']),
            \context_course::instance($course->id)->id,
            true
        );
        $this->setUser($teacher);
        $result = get_class_work::execute($context->id, 'wabc');
        $this->assertSame([(int) $s1->id], array_column($result['copies'], 'userid'));
        // Students of other groups are not listed as not started either.
        $this->setUser($s1);
        save_work::execute($context->id, 'wabc', '');
        $this->setUser($teacher);
        $this->assertSame([(int) $s1->id], array_column(get_class_work::execute($context->id, 'wabc')['notstarted'], 'userid'));
    }

    public function test_separate_groups_are_chosen_before_the_limit(): void {
        $this->resetAfterTest();
        [$context, , $s1, $s2, $course] = $this->setup_course();
        $gen = $this->getDataGenerator();
        $DB = $GLOBALS['DB'];
        $DB->set_field('course', 'groupmode', SEPARATEGROUPS, ['id' => $course->id]);
        $DB->set_field('course', 'groupmodeforce', 1, ['id' => $course->id]);
        assign_capability(
            'moodle/site:accessallgroups',
            CAP_PROHIBIT,
            $DB->get_field('role', 'id', ['shortname' => 'teacher']),
            \context_course::instance($course->id)->id,
            true
        );
        $teacher = $gen->create_and_enrol($course, 'teacher');
        $groupa = $gen->create_group(['courseid' => $course->id]);
        $groupb = $gen->create_group(['courseid' => $course->id]);
        foreach ([$teacher, $s1, $s2] as $user) {
            $gen->create_group_member(['groupid' => $groupa->id, 'userid' => $user->id]);
        }
        // Group A saved first; then group B saves more than MAX_COPIES newer copies.
        $workkey = 'wabc';
        $time = time() - 10000;
        foreach ([$s1, $s2] as $s) {
            $DB->insert_record('filter_cyberlab_work', (object) ['contextid' => $context->id, 'workkey' => $workkey,
                'userid' => $s->id, 'state' => self::STATE, 'status' => '', 'timemodified' => $time++]);
        }
        for ($i = 0; $i <= get_class_work::MAX_COPIES; $i++) {
            $student = $gen->create_and_enrol($course, 'student');
            $gen->create_group_member(['groupid' => $groupb->id, 'userid' => $student->id]);
            $DB->insert_record('filter_cyberlab_work', (object) ['contextid' => $context->id, 'workkey' => $workkey,
                'userid' => $student->id, 'state' => self::STATE, 'status' => '', 'timemodified' => $time++]);
        }
        // The teacher of group A still sees all copies of group A.
        $this->setUser($teacher);
        $copies = get_class_work::execute($context->id, $workkey)['copies'];
        $this->assertEqualsCanonicalizing([(int) $s1->id, (int) $s2->id], array_column($copies, 'userid'));
        // A teacher in no group sees no copies.
        $this->setUser($gen->create_and_enrol($course, 'teacher'));
        $this->assertSame(['copies' => [], 'notstarted' => []], get_class_work::execute($context->id, $workkey));
    }

    public function test_privacy(): void {
        $this->resetAfterTest();
        [$context, , $s1, $s2] = $this->setup_course();
        foreach ([$s1, $s2] as $s) {
            $this->setUser($s);
            save_work::execute($context->id, 'wabc', self::STATE);
        }
        $this->setUser();
        $contexts = provider::get_contexts_for_userid($s1->id);
        $this->assertSame([$context->id], array_map('intval', $contexts->get_contextids()));
        $users = new userlist($context, 'filter_cyberlab');
        provider::get_users_in_context($users);
        $this->assertEqualsCanonicalizing([$s1->id, $s2->id], $users->get_userids());
        provider::export_user_data(new approved_contextlist($s1, 'filter_cyberlab', [$context->id]));
        $data = writer::with_context($context)->get_data([get_string('privacy:path', 'filter_cyberlab')]);
        $this->assertSame(self::STATE, $data->copies[0]->state);
        provider::delete_data_for_user(new approved_contextlist($s1, 'filter_cyberlab', [$context->id]));
        $this->assertSame(1, $GLOBALS['DB']->count_records('filter_cyberlab_work'));
        provider::delete_data_for_users(new approved_userlist($context, 'filter_cyberlab', [$s2->id]));
        $this->assertSame(0, $GLOBALS['DB']->count_records('filter_cyberlab_work'));
    }
}
