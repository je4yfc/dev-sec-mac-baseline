# frozen_string_literal: true

#
# Copyright:: 2015, Patrick Muench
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
# author: Joseph Erdosy

title 'apple intelligence'

control 'intelligence-01' do
  impact 1.0
  title 'Ensure External Intelligence Extensions Is Disabled'
  desc 'Ensure third-party integration in Apple Intelligence is disabled via configuration profile.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowExternalIntelligenceIntegrations').js")) do
    its('stdout.strip') { should eq 'false' }
  end

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowExternalIntelligenceIntegrationsSignIn').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end

control 'intelligence-02' do
  impact 1.0
  title 'Ensure Writing Tools Is Disabled'
  desc 'Ensure writing tools in Apple Intelligence are disabled via configuration profile.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowWritingTools').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end

control 'intelligence-03' do
  impact 1.0
  title 'Ensure Mail Summarization Is Disabled'
  desc 'Ensure mail summarization in Apple Intelligence is disabled via configuration profile.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowMailSummary').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end

control 'intelligence-04' do
  impact 1.0
  title 'Ensure Notes Summarization Is Disabled'
  desc 'Ensure notes summarization in Apple Intelligence is disabled via configuration profile.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowNotesTranscription').js")) do
    its('stdout.strip') { should eq 'false' }
  end

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowNotesTranscriptionSummary').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end
