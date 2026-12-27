@filter @filter_cyberlab @javascript
Feature: Embedded CyberLab exercise renders in a course page
  In order to practise cybersecurity safely in the browser
  As a student
  I need embedded CyberLab exercises to render with collapsible hints

  Background:
    Given the following "courses" exist:
      | fullname | shortname |
      | Security | SEC1      |
    And the following "users" exist:
      | username | firstname | lastname | email                |
      | student1 | Student   | One      | student1@example.com |
    And the following "course enrolments" exist:
      | user     | course | role    |
      | student1 | SEC1   | student |
    And the "cyberlab" filter is "on"

  Scenario: A student opens a page containing a CyberLab Caesar exercise
    Given the following "activities" exist:
      | activity | course | name       | intro | content                                                                                                            |
      | page     | SEC1   | Caesar lab | Intro | <div class="cyberlab-embed" data-cyberlab="1" data-config='{"schema":"cyberlab-v1","module":"crypto_classic","preset":"caesar-brute"}'></div> |
    When I am on the "Caesar lab" "page activity" page logged in as student1
    Then ".cyberlab-workspace" "css_element" should exist
    And "details.cyberlab-hints" "css_element" should exist
