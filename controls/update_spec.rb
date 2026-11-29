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

allow_major_version_deferral = input('allow_major_version_deferral', value: true)

control 'update-01' do
  impact 1.0
  title 'Ensure Apple-provided Software Updates Are Installed'
  desc 'Ensure Apple software update was checked within 30 days and no recommended updates remain pending.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 1.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 1.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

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
  recommended_updates = command('/usr/bin/defaults read /Library/Preferences/com.apple.SoftwareUpdate RecommendedUpdates')
  current_major = current_version.stdout.strip[/\A(\d+)/, 1]&.to_i
  update_output = recommended_updates.stdout.strip
  no_updates = (recommended_updates.exit_status.zero? && update_output.match?(/\A\(\s*\)\z/)) ||
               (recommended_updates.exit_status != 0 && recommended_updates.stderr.match?(/does not exist/i) && command('/usr/bin/defaults read /Library/Preferences/com.apple.SoftwareUpdate').exit_status.zero?)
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
                          pending_versions.all? do |version|
                            !version.nil? && version.split('.').first.to_i > current_major
                          end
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
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 1.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 1.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  state = macos_plist('/var/db/softwareupdate/SoftwareUpdateDDMStatePersistence.plist').params
  ddm_value = state.dig('SUCorePersistedStatePolicyFields', 'SUCoreDDMDeclarationGlobalSettings',
                        'automaticallyDownload')
  value = ddm_value.nil? ? macos_preference('com.apple.SoftwareUpdate', 'AutomaticDownload').value : ddm_value
  describe value do
    it { should be_in [true, 1] }
  end
end

control 'update-03' do
  impact 1.0
  title 'Ensure Install of macOS Updates Is Enabled'
  desc 'Ensure macOS updates are installed automatically when available.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 1.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 1.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  state = macos_plist('/var/db/softwareupdate/SoftwareUpdateDDMStatePersistence.plist').params
  ddm_value = state.dig('SUCorePersistedStatePolicyFields', 'SUCoreDDMDeclarationGlobalSettings',
                        'automaticallyInstallOSUpdates')
  value = if ddm_value.nil?
            macos_preference('com.apple.SoftwareUpdate',
                             'AutomaticallyInstallMacOSUpdates').value
          else
            ddm_value
          end
  describe value do
    it { should be_in [true, 1] }
  end
end

control 'update-04' do
  impact 1.0
  title 'Ensure Install Application Updates from the App Store Is Enabled'
  desc 'Ensure App Store application updates are installed automatically.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 1.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 1.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe.one do
    describe macos_preference('com.apple.SoftwareUpdate', 'AutomaticallyInstallAppUpdates') do
      its('value') { should eq true }
    end
    describe macos_preference('com.apple.commerce', 'AutoUpdate') do
      its('value') { should eq true }
    end
  end
end

control 'update-05' do
  impact 1.0
  title 'Ensure Install Security Responses and System Files Is Enabled'
  desc 'Ensure system data files and security responses install automatically.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 1.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 1.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  state = macos_plist('/var/db/softwareupdate/SoftwareUpdateDDMStatePersistence.plist').params
  ddm_value = state.dig('SUCorePersistedStatePolicyFields', 'SUCoreDDMDeclarationGlobalSettings',
                        'automaticallyInstallSystemAndSecurityUpdates')
  if ddm_value.nil?
    describe macos_preference('com.apple.SoftwareUpdate', 'ConfigDataInstall') do
      its('value') { should eq true }
    end
    describe macos_preference('com.apple.SoftwareUpdate', 'CriticalUpdateInstall') do
      its('value') { should eq true }
    end
  else
    describe ddm_value do
      it { should be_in [true, 1] }
    end
  end
end

control 'update-06' do
  impact 1.0
  title 'Ensure Software Update Deferment Is Less Than or Equal to 30 Days'
  desc 'Ensure software updates are not deferred for more than 30 days.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 1.6', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 1.6', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  %w(enforcedSoftwareUpdateDelay enforcedSoftwareUpdateMajorOSDeferredInstallDelay
     enforcedSoftwareUpdateMinorOSDeferredInstallDelay enforcedSoftwareUpdateNonOSDeferredInstallDelay).each do |key|
    delay = macos_preference('com.apple.applicationaccess', key).value
    describe delay do
      it { should(satisfy { |value| value.nil? || (value.is_a?(Integer) && value.between?(0, 30)) }) }
    end
  end
end
