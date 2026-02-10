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

title 'update policies'

control 'update-01' do
  impact 1.0
  title 'Ensure Download New Updates When Available Is Enabled (Automated)'
  desc 'Ensure macOS automatically downloads new updates when available.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SoftwareUpdate').objectForKey('AutomaticDownload').js")) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'update-02' do
  impact 1.0
  title 'Ensure Install of macOS Updates Is Enabled'
  desc 'Ensure macOS updates are automatically checked and installed.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SoftwareUpdate').objectForKey('AutomaticallyInstallMacOSUpdates').js")) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'update-03' do
  impact 1.0
  title 'Ensure Install Application Updates from the App Store Is Enabled'
  desc 'Ensure App Store updates are automatically installed.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "function run() { let pref1 = ObjC.unwrap($.NSUserDefaults.alloc.initWithSuiteName('com.apple.commerce').objectForKey('AutoUpdate')); let pref2 = ObjC.unwrap($.NSUserDefaults.alloc.initWithSuiteName('com.apple.SoftwareUpdate').objectForKey('AutomaticallyInstallAppUpdates')); if (pref1 == 1 || pref2 == 1) { return('true'); } return('false'); }")) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'update-04' do
  impact 1.0
  title 'Ensure Install Security Responses and System Files Is Enabled'
  desc 'Ensure system data files and critical security updates are automatically installed.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "function run() { let pref1 = ObjC.unwrap($.NSUserDefaults.alloc.initWithSuiteName('com.apple.SoftwareUpdate').objectForKey('ConfigDataInstall')); let pref2 = ObjC.unwrap($.NSUserDefaults.alloc.initWithSuiteName('com.apple.SoftwareUpdate').objectForKey('CriticalUpdateInstall')); if (pref1 == 1 && pref2 == 1) { return('true'); } return('false'); }")) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'update-05' do
  impact 1.0
  title 'Ensure Software Update Deferment Is Less Than or Equal to 30 Days'
  desc 'Ensure enforced software update deferment is at most 30 days when configured.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('enforcedSoftwareUpdateDelay').js")) do
    its('stdout.strip') do
      should satisfy { |v| v.empty? || v == 'null' || v == 'undefined' || (v.match?(/^\d+$/) && v.to_i <= 30) }
    end
  end
end
