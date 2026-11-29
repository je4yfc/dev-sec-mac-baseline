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

require 'time'

only_if('macOS 26 or newer') { os.release.to_i >= 26 }

time_machine_max_age = input('time_machine_max_backup_age_hours', value: 24)
login_window_message = input('login_window_message', value: '')

local_users = users.where { uid >= 500 && uid < 65_534 && !%w(Guest Shared).include?(username) }.usernames

control 'system-01' do
  impact 1.0
  title 'Ensure Backup Automatically is Enabled If Time Machine Is Enabled'
  desc 'Ensure Time Machine is configured to back up automatically when enabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.3.4.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.3.4.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  destinations = macos_plist('/Library/Preferences/com.apple.TimeMachine.plist').params.fetch('Destinations', [])
  only_if('Time Machine destinations configured') { !destinations.empty? }
  describe macos_preference('com.apple.TimeMachine', 'AutoBackup') do
    its('value') { should be_in [nil, true, 1] }
  end
  destinations.each do |destination|
    dates = destination.fetch('SnapshotDates', []).map { |date| Time.parse(date) }
    describe dates do
      it { should_not be_empty }
      it {
        should(satisfy do |values|
          !values.empty? && (Time.now - values.max).between?(0, time_machine_max_age * 3600)
        end)
      }
    end
  end
end

control 'system-02' do
  impact 1.0
  title 'Ensure Time Machine Volumes Are Encrypted If Time Machine Is Enabled'
  desc 'Ensure external Time Machine backup destinations are encrypted.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.3.4.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.3.4.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  destinations = macos_plist('/Library/Preferences/com.apple.TimeMachine.plist').params.fetch('Destinations', [])
  only_if('Time Machine destinations configured') { !destinations.empty? }
  destinations.each do |destination|
    describe destination do
      its(['NotEncrypted']) { should be_in [nil, false, 0] }
    end
  end
end

control 'system-03' do
  impact 1.0
  title 'Audit Menu Bar and Control Center Icons'
  desc 'Review Menu Bar and Control Center icons for unauthorized background sensors.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.4.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.4.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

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
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.7.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.7.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  local_users.each do |username|
    describe macos_preference('com.apple.dock', 'wvous-bl-corner', username) do
      its('value') { should_not eq 6 }
    end
    describe macos_preference('com.apple.dock', 'wvous-tl-corner', username) do
      its('value') { should_not eq 6 }
    end
    describe macos_preference('com.apple.dock', 'wvous-tr-corner', username) do
      its('value') { should_not eq 6 }
    end
    describe macos_preference('com.apple.dock', 'wvous-br-corner', username) do
      its('value') { should_not eq 6 }
    end
  end
end

control 'system-05' do
  impact 1.0
  title 'Audit Universal Control Settings'
  desc 'Review Universal Control keyboard/mouse sharing across nearby Apple devices.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.8.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.8.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.universalcontrol', 'Disable') do
    its('value') { should eq input('universal_control_disabled') }
  end
end

control 'system-06' do
  impact 1.0
  title 'Ensure Help Apple Improve Search Is Disabled'
  desc 'Ensure sharing Siri & Spotlight search queries with Apple is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.9.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.9.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.assistant.support', 'Search Queries Data Sharing Status') do
    its('value') { should eq 2 }
  end
end

control 'system-07' do
  impact 1.0
  title 'Ensure the OS Is Not Active When Resuming from Standby (Intel)'
  desc 'Ensure standby delay and standby power management parameters are set.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.10.1.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  only_if('Tahoe Intel MacBook target') do
    os.release.to_i == 26 && command('/usr/bin/uname -m').stdout.strip == 'x86_64' && command('/usr/sbin/sysctl -n hw.model').stdout.include?('MacBook')
  end

  settings = command('/usr/bin/pmset -g custom').stdout.split('Battery Power:').last.to_s.split('AC Power:').first.to_s
  { 'standbydelaylow' => 0..900, 'standbydelayhigh' => 0..900, 'highstandbythreshold' => 90..100,
    'hibernatemode' => 25..25, 'destroyfvkeyonstandby' => 1..1 }.each do |key, range|
    describe settings[/^\s*#{key}\s+(\d+)/, 1]&.to_i do
      it { should be_in range }
    end
  end
end

control 'system-08' do
  impact 1.0
  title 'Ensure Sleep and Display Sleep Is Enabled'
  desc 'Ensure sleep and display sleep timers are enabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.10.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.10.1.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  only_if('MacBook target; Tahoe requires Apple silicon') do
    command('/usr/sbin/sysctl -n hw.model').stdout.include?('MacBook') && (os.release.to_i >= 27 || command('/usr/bin/uname -m').stdout.strip == 'arm64')
  end

  settings = command('/usr/bin/pmset -g custom').stdout.split('Battery Power:').last.to_s.split('AC Power:').first.to_s
  sleep_minutes = settings[/^\s+sleep\s+(\d+)/, 1]&.to_i
  display_minutes = settings[/^\s+displaysleep\s+(\d+)/, 1]&.to_i
  idle = macos_preference('com.apple.screensaver', 'idleTime').value
  screen_saver_compliant = idle.is_a?(Numeric) && idle.between?(1, 900)
  sleep_compliant = sleep_minutes && display_minutes && sleep_minutes.between?(1, 15) &&
                    display_minutes.between?(1, 10) && display_minutes <= sleep_minutes
  describe 'Sleep and display sleep, or compliant screen saver' do
    subject { screen_saver_compliant || sleep_compliant }
    it { should eq true }
  end
end

control 'system-09' do
  impact 1.0
  title 'Ensure Power Nap Is Disabled for Intel Macs'
  desc 'Ensure Power Nap background synchronization during sleep is disabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.10.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  only_if('Tahoe Intel target') { os.release.to_i == 26 && command('/usr/bin/uname -m').stdout.strip == 'x86_64' }

  describe command('/usr/bin/pmset -g custom') do
    its('exit_status') { should eq 0 }
    its('stdout') { should_not match(/^\s*powernap\s+[1-9]/) }
  end
end

control 'system-10' do
  impact 1.0
  title 'Ensure Wake for Network Access Is Disabled'
  desc 'Ensure system does not wake from sleep for incoming network requests.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.10.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.10.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  settings = command('/usr/bin/pmset -g custom')
  values = settings.stdout.scan(/^\s*womp\s+(\d+)/).flatten.map(&:to_i)
  describe values do
    it { should_not be_empty }
    it { should all eq 0 }
  end
end

control 'system-11' do
  impact 1.0
  title 'Ensure an Inactivity Interval of 15 Minutes Or Less for the Screen Saver Is Enabled'
  desc 'Ensure screen saver idle timeout is set to 900 seconds (15 minutes) or less.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.11.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.11.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.screensaver', 'idleTime') do
    its('value') { should be <= 900 }
    its('value') { should be > 0 }
  end
end

control 'system-12' do
  impact 1.0
  title 'Ensure Require Password After Screen Saver Begins or Display Is Turned Off Is Enabled'
  desc 'Ensure password unlock prompt triggers within 5 seconds or immediately after screen saver starts.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.11.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.11.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe.one do
    describe command('/usr/sbin/sysadminctl -screenLock status') do
      its('exit_status') { should eq 0 }
      its('stderr') { should match(/screenLock delay is (immediate|5 seconds)/) }
    end
    describe 'Managed screen lock' do
      subject do
        [macos_preference('com.apple.screensaver', 'askForPassword').value,
         macos_preference('com.apple.screensaver', 'askForPasswordDelay').value]
      end
      it { should(satisfy { |values| [true, 1].include?(values.first) && [0, 5].include?(values[1]) }) }
    end
  end
end

control 'system-13' do
  impact 1.0
  title 'Ensure a Custom Message for the Login Screen Is Enabled'
  desc 'Ensure login window screen displays an organization contact/banner message.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.11.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.11.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  message = macos_preference('com.apple.loginwindow', 'LoginwindowText').value
  describe message do
    it { should(satisfy { |value| value.is_a?(String) && !value.strip.empty? }) }
    it { should eq login_window_message } unless login_window_message.empty?
  end
end

control 'system-14' do
  impact 1.0
  title 'Ensure Login Window Displays as Name and Password Is Enabled'
  desc 'Ensure login window prompts for username and password rather than presenting user list.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.11.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.11.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.loginwindow', 'SHOWFULLNAME') do
    its('value') { should eq true }
  end
end

control 'system-15' do
  impact 1.0
  title 'Ensure Show Password Hints Is Disabled'
  desc 'Ensure password hints on login window unlock failures are disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.11.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.11.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.loginwindow', 'RetriesUntilHint') do
    its('value') { should eq 0 }
  end
end

control 'system-16' do
  impact 1.0
  title 'Ensure On-Device Dictation Is Enabled'
  desc 'Ensure dictation voice processing occurs locally on-device rather than sending audio to servers.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.18.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.18.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.applicationaccess', 'forceOnDeviceOnlyDictation') do
    its('value') { should eq true }
  end
end

control 'system-17' do
  impact 1.0
  title 'Ensure User Installation of Configuration Profiles Is Disabled'
  desc 'Ensure User Installation of Configuration Profiles Is Disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.3.5.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.3.5.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe macos_preference('com.apple.applicationaccess', 'allowUIConfigurationProfileInstallation') do
    its('value') { should eq false }
  end
end

control 'system-18' do
  impact 1.0
  title 'Audit iPhone Mirroring'
  desc 'Audit iPhone Mirroring.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.7.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.7.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe 'Organizational review' do
    skip 'Review allowiPhoneMirroring in com.apple.applicationaccess against organizational requirements.'
  end
end

control 'system-19' do
  impact 1.0
  title 'Audit Game Center Settings'
  desc 'Audit Game Center Settings.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.14.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.14.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe macos_preference('com.apple.applicationaccess', 'allowGameCenter') do
    its('value') { should eq input('game_center_allowed') }
  end
end

control 'system-20' do
  impact 1.0
  title 'Audit Wallet and Apple Pay Settings'
  desc 'Audit Wallet and Apple Pay Settings.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.16.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.16.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe 'Organizational review' do
    skip 'Review Wallet and Apple Pay settings against organizational requirements.'
  end
end
