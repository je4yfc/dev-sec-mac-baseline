# frozen_string_literal: true

#
# Copyright:: 2026, DevSec Hardening Framework Team
# Copyright:: 2026, Joseph Erdosy
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

time_machine_max_age = input('time_machine_max_backup_age_hours', value: 24)
login_window_message = input('login_window_message', value: '')

control 'system-01' do
  impact 1.0
  title 'Ensure Backup Automatically is Enabled If Time Machine Is Enabled'
  desc 'Ensure Time Machine is configured to back up automatically when enabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.3.4.1'

  tm_enabled = command('/usr/bin/defaults read /Library/Preferences/com.apple.TimeMachine AutoBackup 2>/dev/null').stdout.strip

  describe 'Time Machine automatic backup setting' do
    it 'is enabled when Time Machine is in use' do
      if tm_enabled.empty?
        skip 'Time Machine is not enabled on this system'
      else
        expect(tm_enabled).to eq '1'
      end
    end
  end
end

control 'system-02' do
  impact 1.0
  title 'Ensure Time Machine Volumes Are Encrypted If Time Machine Is Enabled'
  desc 'Ensure external Time Machine backup destinations are encrypted.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.3.4.2'

  tm_dest = command('/usr/bin/tmutil destinationinfo 2>/dev/null')

  describe 'Time Machine volume encryption' do
    it 'requires backup volumes to be encrypted' do
      if tm_dest.exit_status != 0 || tm_dest.stdout.include?('No destinations configured')
        skip 'No Time Machine destinations configured'
      else
        expect(tm_dest.stdout).to match(/Encrypted:\s*Yes/i)
      end
    end
  end
end

control 'system-03' do
  impact 1.0
  title 'Audit Menu Bar and Control Center Icons'
  desc 'Review Menu Bar and Control Center icons for unauthorized background sensors.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.4.1'

  describe 'Menu Bar and Control Center icons' do
    it('requires manual review') do
      skip 'Verify Menu Bar and Control Center items against organizational policy.'
    end
  end
end

control 'system-04' do
  impact 1.0
  title 'Ensure Screen Saver Hot Corners Are Secure'
  desc 'Ensure hot corners are not configured to disable screen saver or bypass screen lock.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.7.1'

  hot_corners = command('/usr/bin/defaults read com.apple.dock | grep -E "wks-corner-[a-z]+-corner" 2>/dev/null')

  describe 'Screen Saver Hot Corner actions' do
    it 'should not include Disable Screen Saver action (6)' do
      expect(hot_corners.stdout).not_to match(/=\s*6;/)
    end
  end
end

control 'system-05' do
  impact 1.0
  title 'Audit Universal Control Settings'
  desc 'Review Universal Control keyboard/mouse sharing across nearby Apple devices.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.8.1'

  describe 'Universal Control configuration' do
    it('requires manual review') do
      skip 'Verify Universal Control settings against organizational device segregation policies.'
    end
  end
end

control 'system-06' do
  impact 1.0
  title 'Ensure Help Apple Improve Search Is Disabled'
  desc 'Ensure sharing Siri & Spotlight search queries with Apple is disabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.9.1'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.assistant.support').objectForKey('Search Queries Data Sharing Status').js")) do
    its('stdout.strip') { should eq '2' }
  end
end

control 'system-07' do
  impact 1.0
  title 'Ensure the OS Is Not Active When Resuming from Standby (Intel)'
  desc 'Ensure standby delay and standby power management parameters are set.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.10.1.1'

  only_if('Intel Mac target') { command('/usr/bin/uname -m').stdout.strip == 'x86_64' }

  describe command('/usr/bin/pmset -g custom') do
    its('stdout') { should match(/standby\s+1/i) }
  end
end

control 'system-08' do
  impact 1.0
  title 'Ensure Sleep and Display Sleep Is Enabled on Apple Silicon Devices'
  desc 'Ensure sleep and display sleep timers are enabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.10.1.2'

  describe command('/usr/bin/pmset -g custom') do
    its('stdout') { should match(/displaysleep\s+([1-9]|10)\b/) }
  end
end

control 'system-09' do
  impact 1.0
  title 'Ensure Power Nap Is Disabled for Intel Macs'
  desc 'Ensure Power Nap background synchronization during sleep is disabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.10.2'

  only_if('Intel Mac target') { command('/usr/bin/uname -m').stdout.strip == 'x86_64' }

  describe command('/usr/bin/pmset -g custom') do
    its('stdout') { should match(/powernap\s+0/i) }
  end
end

control 'system-10' do
  impact 1.0
  title 'Ensure Wake for Network Access Is Disabled'
  desc 'Ensure system does not wake from sleep for incoming network requests.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.10.3'

  describe command('/usr/bin/pmset -g custom') do
    its('stdout') { should match(/(wakenetworkaccess|womp)\s+0/i) }
  end
end

control 'system-11' do
  impact 1.0
  title 'Ensure an Inactivity Interval of 15 Minutes Or Less for the Screen Saver Is Enabled'
  desc 'Ensure screen saver idle timeout is set to 900 seconds (15 minutes) or less.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.11.1'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.screensaver').objectForKey('idleTime').js")) do
    its('stdout.strip.to_i') { should be <= 900 }
    its('stdout.strip.to_i') { should be > 0 }
  end
end

control 'system-12' do
  impact 1.0
  title 'Ensure Require Password After Screen Saver Begins or Display Is Turned Off Is Enabled'
  desc 'Ensure password unlock prompt triggers within 5 seconds or immediately after screen saver starts.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.11.2'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.screensaver').objectForKey('askForPassword').js")) do
    its('stdout.strip') { should eq '1' }
  end

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.screensaver').objectForKey('askForPasswordDelay').js")) do
    its('stdout.strip.to_i') { should be <= 5 }
  end
end

control 'system-13' do
  impact 1.0
  title 'Ensure a Custom Message for the Login Screen Is Enabled'
  desc 'Ensure login window screen displays an organization contact/banner message.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.11.3'

  msg_cmd = command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.loginwindow').objectForKey('LoginwindowText').js"))

  describe 'login window custom message' do
    it 'is configured' do
      expect(msg_cmd.stdout.strip).not_to be_empty
      if !login_window_message.nil? && !login_window_message.empty?
        expect(msg_cmd.stdout.strip).to eq login_window_message
      end
    end
  end
end

control 'system-14' do
  impact 1.0
  title 'Ensure Login Window Displays as Name and Password Is Enabled'
  desc 'Ensure login window prompts for username and password rather than presenting user list.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.11.4'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.loginwindow').objectForKey('SHOWFULLNAME').js")) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'system-15' do
  impact 1.0
  title 'Ensure Show Password Hints Is Disabled'
  desc 'Ensure password hints on login window unlock failures are disabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.11.5'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.loginwindow').objectForKey('RetriesUntilHint').js")) do
    its('stdout.strip.to_i') { should eq 0 }
  end
end

control 'system-16' do
  impact 1.0
  title 'Ensure On-Device Dictation Is Enabled'
  desc 'Ensure dictation voice processing occurs locally on-device rather than sending audio to servers.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.18.1'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.speech.recognition.AppleSpeechRecognition.prefs').objectForKey('DictationOnDeviceOnly').js")) do
    its('stdout.strip') { should eq 'true' }
  end
end
