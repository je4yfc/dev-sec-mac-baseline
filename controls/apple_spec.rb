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

local_users = users.where { uid >= 500 && uid < 65_534 && !%w(Guest Shared).include?(username) }.usernames

control 'apple-01' do
  impact 1.0
  title 'Audit iCloud Passwords & Keychain'
  desc 'Review iCloud Passwords & Keychain synchronization against organizational requirements.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.1.1.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.1.1.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe 'iCloud Passwords & Keychain configuration' do
    it('requires manual review') do
      skip 'Verify whether iCloud Passwords & Keychain synchronization aligns with organizational security policy.'
    end
  end
end

control 'apple-02' do
  impact 1.0
  title 'Audit iCloud Drive'
  desc 'Review iCloud Drive usage against organizational data governance requirements.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.1.1.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.1.1.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe 'iCloud Drive configuration' do
    it('requires manual review') do
      skip 'Verify whether iCloud Drive storage aligns with organizational requirements.'
    end
  end
end

control 'apple-03' do
  impact 1.0
  title 'Ensure iCloud Drive Document and Desktop Sync Is Disabled'
  desc 'Ensure automatic synchronization of Desktop and Documents folders to iCloud Drive is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.1.1.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.1.1.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe macos_preference('com.apple.applicationaccess', 'allowCloudDesktopAndDocuments') do
    its('value') { should eq false }
  end
end

control 'apple-04' do
  impact 1.0
  title 'Audit Security Keys Used With Apple Accounts'
  desc 'Review security key requirements for Apple Accounts.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.1.1.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.1.1.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe 'Apple Account Security Keys' do
    it('requires manual review') do
      skip 'Verify that Security Keys configuration meets organizational two-factor requirements.'
    end
  end
end

control 'apple-05' do
  impact 1.0
  title 'Audit Freeform Sync to iCloud'
  desc 'Review iCloud Freeform whiteboard synchronization against organizational rules.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.1.1.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.1.1.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe 'Freeform iCloud Sync' do
    it('requires manual review') do
      skip 'Verify that Freeform whiteboard iCloud sync is configured per organizational requirements.'
    end
  end
end

control 'apple-06' do
  impact 1.0
  title 'Audit Find My Mac'
  desc 'Review Find My Mac device tracking usage against organizational MDM requirements.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.1.1.6', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.1.1.6', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe 'Find My Mac configuration' do
    it('requires manual review') do
      skip 'Verify that Find My Mac tracking complies with organizational device management requirements.'
    end
  end
end

control 'apple-08' do
  impact 1.0
  title 'Ensure External Intelligence Extensions Is Disabled'
  desc 'Ensure integration with third-party external generative AI services is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.5.1.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.5.1.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.applicationaccess', 'allowExternalIntelligenceIntegrations') do
    its('value') { should eq false }
  end

  describe macos_preference('com.apple.applicationaccess', 'allowExternalIntelligenceIntegrationsSignIn') do
    its('value') { should eq false }
  end
end

control 'apple-09' do
  impact 1.0
  title 'Ensure Writing Tools Is Disabled'
  desc 'Ensure Apple Intelligence Writing Tools feature is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.5.1.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.5.1.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.applicationaccess', 'allowWritingTools') do
    its('value') { should eq false }
  end
end

control 'apple-10' do
  impact 1.0
  title 'Ensure Mail Summarization Is Disabled'
  desc 'Ensure Apple Intelligence Mail summarization feature is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.5.1.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.5.1.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.applicationaccess', 'allowMailSummary') do
    its('value') { should eq false }
  end
end

control 'apple-11' do
  impact 1.0
  title 'Ensure Notes Summarization Is Disabled'
  desc 'Ensure Apple Intelligence Notes transcription & summarization feature is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.5.1.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.5.1.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.applicationaccess', 'allowNotesTranscription') do
    its('value') { should eq false }
  end

  describe macos_preference('com.apple.applicationaccess', 'allowNotesTranscriptionSummary') do
    its('value') { should eq false }
  end
end

control 'apple-12' do
  impact 1.0
  title 'Ensure Siri Is Disabled'
  desc 'Ensure Siri assistant is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.5.2.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.5.2.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.applicationaccess', 'allowAssistant') do
    its('value') { should eq false }
  end
end

control 'apple-13' do
  impact 1.0
  title 'Ensure Listen for (Siri) Is Disabled'
  desc 'Ensure Siri voice trigger listening is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.5.2.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.5.2.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  local_users.each do |username|
    describe macos_preference('com.apple.Siri', 'VoiceTriggerUserEnabled', username) do
      its('value') { should be_in [false, 0] }
    end
  end
end

control 'apple-14' do
  impact 1.0
  title 'Configure Access Apple Private Cloud Compute for Organizational Compliance'
  desc 'Configure Access Apple Private Cloud Compute for Organizational Compliance.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.5.1.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.5.1.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe 'Organizational review' do
    skip 'Review PCC access against organizational policy, including network controls; hosts-file entries alone do not establish effective blocking.'
  end
end

control 'apple-15' do
  impact 1.0
  title 'Ensure Safari Reader Summarization Is Disabled'
  desc 'Ensure Safari Reader Summarization Is Disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.5.1.6', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.5.1.6', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.applicationaccess', 'allowSafariSummary') do
    its('value') { should eq false }
  end
end

control 'apple-16' do
  impact 1.0
  title 'Ensure Mail Smart Replies Is Disabled'
  desc 'Ensure Mail Smart Replies Is Disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.5.1.7', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.5.1.7', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.applicationaccess', 'allowMailSmartReplies') do
    its('value') { should eq false }
  end
end
