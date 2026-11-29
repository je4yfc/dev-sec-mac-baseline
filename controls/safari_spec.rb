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

only_if('macOS 26 or newer') { os.release.to_i >= 26 }

safari_history_age = input('safari_history_age_days', value: 365)
safari_hide_ip = input('safari_hide_ip_setting', value: 33_422_564)

local_users = users.where { uid >= 500 && uid < 65_534 && !%w(Guest Shared).include?(username) }.usernames

control 'safari-01' do
  impact 1.0
  title 'Audit Show All Filename Extensions'
  desc 'Review Finder configuration for displaying all file extensions.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 6.1.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 6.1.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  local_users.each do |username|
    describe macos_preference('.GlobalPreferences', 'AppleShowAllExtensions', username) do
      its('value') { should eq true }
    end
  end
end

control 'safari-02' do
  impact 1.0
  title 'Ensure Protect Mail Activity in Mail Is Enabled'
  desc 'Ensure Mail Privacy Protection is enabled in Apple Mail.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 6.2.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 6.2.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe 'Mail Privacy Protection' do
    it('requires manual review') do
      skip 'Verify Mail Privacy Protection settings in Mail > Settings > Privacy.'
    end
  end
end

control 'safari-03' do
  impact 1.0
  title 'Ensure Automatic Opening of Safe Files in Safari Is Disabled'
  desc 'Ensure Safari does not automatically open downloaded safe files.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 6.3.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 6.3.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.Safari', 'AutoOpenSafeDownloads') do
    its('value') { should eq false }
  end
end

control 'safari-04' do
  impact 1.0
  title 'Audit History and Remove History Items'
  desc 'Review Safari history retention settings.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 6.3.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 6.3.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe macos_preference('com.apple.Safari', 'HistoryAgeInDaysLimit') do
    its('value') { should eq safari_history_age }
  end
end

control 'safari-05' do
  impact 1.0
  title 'Ensure Warn When Visiting A Fraudulent Website in Safari Is Enabled'
  desc 'Ensure Safari phishing and malware website warning is enabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 6.3.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 6.3.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.Safari', 'WarnAboutFraudulentWebsites') do
    its('value') { should eq true }
  end
end

control 'safari-06' do
  impact 1.0
  title 'Ensure Prevent Cross-site Tracking in Safari Is Enabled'
  desc 'Ensure Safari Intelligent Tracking Prevention (ITP) is enabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 6.3.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 6.3.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.Safari', 'BlockStoragePolicy') do
    its('value') { should eq 2 }
  end

  describe macos_preference('com.apple.Safari', 'WebKitPreferences.storageBlockingPolicy') do
    its('value') { should eq 1 }
  end

  describe macos_preference('com.apple.Safari', 'WebKitStorageBlockingPolicy') do
    its('value') { should eq 1 }
  end
end

control 'safari-07' do
  impact 1.0
  title 'Audit Hide IP Address in Safari Setting'
  desc 'Review Safari Hide IP Address preference setting.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 6.3.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 6.3.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  # The benchmark examples encode availability in changing high bits; bits 2/3 select tracker/website protection.
  required = safari_hide_ip.to_i & 12
  local_users.each do |username|
    home = user(username).home
    result = command("/usr/bin/defaults read #{Shellwords.escape(home + '/Library/Containers/com.apple.Safari/Data/Library/Preferences/com.apple.Safari')} WBSPrivacyProxyAvailabilityTraffic")
    describe result do
      its('exit_status') { should eq 0 }
      its('stdout.strip') { should match(/\A\d+\z/) }
    end
    describe username do
      subject { result.stdout.to_i & 12 }
      it { should(satisfy { |value| required.zero? ? value.zero? : (value & required) == required }) }
    end
  end
end

control 'safari-08' do
  impact 1.0
  title 'Ensure Advertising Privacy Protection in Safari Is Enabled'
  desc 'Ensure Safari Private Click Measurement advertising privacy protection is enabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 6.3.6', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 6.3.6', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.Safari', 'WebKitPreferences.privateClickMeasurementEnabled') do
    its('value') { should eq true }
  end
end

control 'safari-09' do
  impact 1.0
  title 'Ensure Show Full Website Address in Safari Is Enabled'
  desc 'Ensure Safari Smart Search Field displays the full URL.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 6.3.7', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 6.3.7', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.Safari', 'ShowFullURLInSmartSearchField') do
    its('value') { should eq true }
  end
end

control 'safari-10' do
  impact 1.0
  title 'Audit AutoFill'
  desc 'Review Safari AutoFill preferences for user profiles, usernames, and credit cards.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 6.3.8', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 6.3.8', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe 'Safari AutoFill configuration' do
    it('requires manual review') do
      skip 'Verify Safari AutoFill settings against organizational credential storage policies.'
    end
  end
end

control 'safari-11' do
  impact 1.0
  title 'Audit Pop-up Windows'
  desc 'Review Safari pop-up window blocking settings.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 6.3.9', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 6.3.9', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe 'Safari Pop-up window blocking' do
    it('requires manual review') do
      skip 'Verify Safari pop-up blocking preferences.'
    end
  end
end

control 'safari-12' do
  impact 1.0
  title 'Ensure Show Status Bar Is Enabled'
  desc 'Ensure Safari status bar displays link destinations.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 6.3.10', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 6.3.10', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.Safari', 'ShowOverlayStatusBar') do
    its('value') { should eq true }
  end
end

control 'safari-13' do
  impact 1.0
  title 'Ensure Secure Keyboard Entry Terminal.app Is Enabled'
  desc 'Ensure Terminal.app Secure Keyboard Entry mode is enabled to prevent keyloggers.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 6.4.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 6.4.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.Terminal', 'SecureKeyboardEntry') do
    its('value') { should eq true }
  end
end

control 'safari-14' do
  impact 1.0
  title 'Audit Passwords'
  desc 'Review Passwords app and keychain security recommendations.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 6.5.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 6.5.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe 'Passwords app audit' do
    it('requires manual review') do
      skip 'Perform periodic audit of saved passwords for compromise or reuse in Passwords app.'
    end
  end
end
