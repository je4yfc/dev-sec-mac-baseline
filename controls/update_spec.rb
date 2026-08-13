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

allow_major_version_deferral = input('allow_major_version_deferral', value: true)

control 'update-01' do
  impact 1.0
  title 'Ensure Apple-provided Software Updates Are Installed'
  desc 'Ensure Apple software update was checked within 30 days and no recommended updates remain pending.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 1.1'

  last_check = command('/usr/bin/defaults read /Library/Preferences/com.apple.SoftwareUpdate LastFullSuccessfulDate 2>/dev/null').stdout.strip
  last_check_time = begin
    Time.parse(last_check)
  rescue ArgumentError
    nil
  end

  describe last_check_time do
    it { should_not be_nil }
    it 'is no more than 30 days old' do
      expect(last_check_time).not_to be_nil
      age = Time.now - last_check_time
      expect(age).to be_between(0, 30 * 24 * 60 * 60)
    end
  end

  current_version = command('/usr/bin/sw_vers -productVersion')
  recommended_updates = command('/usr/bin/defaults read /Library/Preferences/com.apple.SoftwareUpdate RecommendedUpdates 2>/dev/null')
  current_major = current_version.stdout.strip[/\A(\d+)/, 1]&.to_i
  update_output = recommended_updates.stdout.strip
  no_updates = (recommended_updates.exit_status.zero? && update_output.match?(/\A\(\s*\)\z/)) ||
               (recommended_updates.exit_status != 0 && recommended_updates.stderr.match?(/does not exist/i))
  pending_items = update_output.scan(/\{(.*?)\}/m).flatten
  pending_versions = pending_items.map do |item|
    item[/"?Display Version"?\s*=\s*"?(\d+(?:\.\d+)*)"?\s*;/i, 1]
  end

  updates_compliant = if no_updates
                        true
                      elsif recommended_updates.exit_status != 0 || !allow_major_version_deferral
                        false
                      else
                        !current_major.nil? && !pending_items.empty? &&
                          pending_versions.all? { |version| !version.nil? && version.split('.').first.to_i > current_major }
                      end

  describe 'pending Apple software updates' do
    subject { updates_compliant }
    it { should eq true }
  end
end

control 'update-02' do
  impact 1.0
  title 'Ensure Download New Updates When Available Is Enabled'
  desc 'Ensure macOS automatically downloads new updates when available.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 1.2'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SoftwareUpdate').objectForKey('AutomaticDownload').js")) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'update-03' do
  impact 1.0
  title 'Ensure Install of macOS Updates Is Enabled'
  desc 'Ensure macOS updates are installed automatically when available.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 1.3'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SoftwareUpdate').objectForKey('AutomaticallyInstallMacOSUpdates').js")) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'update-04' do
  impact 1.0
  title 'Ensure Install Application Updates from the App Store Is Enabled'
  desc 'Ensure App Store application updates are installed automatically.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 1.4'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SoftwareUpdate').objectForKey('AutomaticallyInstallAppUpdates').js")) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'update-05' do
  impact 1.0
  title 'Ensure Install Security Responses and System Files Is Enabled'
  desc 'Ensure system data files and security responses install automatically.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 1.5'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SoftwareUpdate').objectForKey('ConfigDataInstall').js")) do
    its('stdout.strip') { should eq 'true' }
  end

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SoftwareUpdate').objectForKey('CriticalUpdateInstall').js")) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'update-06' do
  impact 1.0
  title 'Ensure Software Update Deferment Is Less Than or Equal to 30 Days'
  desc 'Ensure software updates are not deferred for more than 30 days.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 1.6'

  defer_cmd = command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SoftwareUpdate').objectForKey('enforceSoftwareUpdateDelay').js"))
  days_cmd = command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SoftwareUpdate').objectForKey('forceDelayedAppSoftwareUpdates').js"))
  days_val = days_cmd.stdout.strip.to_i

  describe 'software update deferral period' do
    it 'is disabled or set to 30 days or less' do
      if defer_cmd.stdout.strip == 'true'
        expect(days_val).to be <= 30
      else
        expect(true).to eq true
      end
    end
  end
end
