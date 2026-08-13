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

control 'apple-01' do
  impact 1.0
  title 'Audit iCloud Passwords & Keychain'
  desc 'Review iCloud Passwords & Keychain synchronization against organizational requirements.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.1.1.1'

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
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.1.1.2'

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
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.1.1.3'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.finder').objectForKey('FXICloudDriveDesktop').js")) do
    its('stdout.strip') { should_not eq 'true' }
  end

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.finder').objectForKey('FXICloudDriveDocuments').js")) do
    its('stdout.strip') { should_not eq 'true' }
  end
end

control 'apple-04' do
  impact 1.0
  title 'Audit Security Keys Used With Apple Accounts'
  desc 'Review security key requirements for Apple Accounts.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.1.1.4'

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
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.1.1.5'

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
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.1.1.6'

  describe 'Find My Mac configuration' do
    it('requires manual review') do
      skip 'Verify that Find My Mac tracking complies with organizational device management requirements.'
    end
  end
end

control 'apple-07' do
  impact 1.0
  title 'Audit App Store Password Settings'
  desc 'Review App Store password grace period settings.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.1.2'

  describe 'App Store Password settings' do
    it('requires manual review') do
      skip 'Verify App Store purchase password requirements in System Settings > Apple Account > Media & Purchases.'
    end
  end
end

control 'apple-08' do
  impact 1.0
  title 'Ensure External Intelligence Extensions Is Disabled'
  desc 'Ensure integration with third-party external generative AI services is disabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.5.1.1'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowExternalIntelligenceIntegrations').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end

control 'apple-09' do
  impact 1.0
  title 'Ensure Writing Tools Is Disabled'
  desc 'Ensure Apple Intelligence Writing Tools feature is disabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.5.1.2'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowWritingTools').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end

control 'apple-10' do
  impact 1.0
  title 'Ensure Mail Summarization Is Disabled'
  desc 'Ensure Apple Intelligence Mail summarization feature is disabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.5.1.3'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowMailSummary').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end

control 'apple-11' do
  impact 1.0
  title 'Ensure Notes Summarization Is Disabled'
  desc 'Ensure Apple Intelligence Notes transcription & summarization feature is disabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.5.1.4'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowNotesTranscriptionSummary').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end

control 'apple-12' do
  impact 1.0
  title 'Ensure Siri Is Disabled'
  desc 'Ensure Siri assistant is disabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.5.2.1'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowAssistant').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end

control 'apple-13' do
  impact 1.0
  title 'Ensure Listen for (Siri) Is Disabled'
  desc 'Ensure Siri voice trigger listening is disabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.5.2.2'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.Siri').objectForKey('VoiceTriggerUserEnabled').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end
