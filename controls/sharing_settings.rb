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

title 'sharing settings'

sharing_users = users.where { uid >= 501 }.usernames

control 'sharing-01' do
  impact 1.0
  title 'Ensure Printer Sharing Is Disabled'
  desc 'Ensure CUPS printer sharing is disabled.'

  describe command('/usr/sbin/cupsctl | /usr/bin/grep -c "_share_printers=0"') do
    its('stdout.strip') { should eq '1' }
  end
end

control 'sharing-02' do
  impact 1.0
  title 'Ensure Remote Apple Events Is Disabled'
  desc 'Ensure Remote Apple Events is disabled.'

  describe command('/usr/sbin/systemsetup -getremoteappleevents') do
    its('stdout') { should match(/Remote Apple Events:\s+Off/i) }
  end
end

control 'sharing-03' do
  impact 1.0
  title 'Ensure Internet Sharing Is Disabled'
  desc 'Ensure Internet Sharing is disabled by configuration profile or system setting.'

  describe.one do
    describe command('/usr/bin/defaults read /Library/Preferences/SystemConfiguration/com.apple.nat 2>/dev/null | /usr/bin/grep -c "Enabled = 1;"') do
      its('stdout.strip') { should eq '0' }
    end

    describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.MCX').objectForKey('forceInternetSharingOff').js")) do
      its('stdout.strip') { should eq 'true' }
    end
  end
end

control 'sharing-04' do
  impact 1.0
  title 'Ensure Content Caching Is Disabled'
  desc 'Ensure Content Caching is disabled.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "function run() { let pref1 = ObjC.unwrap($.NSUserDefaults.alloc.initWithSuiteName('com.apple.AssetCache').objectForKey('Activated')); let pref2 = ObjC.unwrap($.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowContentCaching')); if ((pref1 == 0) || (pref2 == 0)) { return('true'); } return('false'); }")) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'sharing-05' do
  impact 1.0
  title 'Ensure Media Sharing Is Disabled'
  desc 'Ensure Media Sharing is disabled via configuration profile.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "function run() { let pref1 = ObjC.unwrap($.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowMediaSharing')); let pref2 = ObjC.unwrap($.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowMediaSharingModification')); if (pref1 == 0 && pref2 == 0) { return('true'); } return('false'); }")) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'sharing-06' do
  impact 1.0
  title 'Ensure Bluetooth Sharing Is Disabled'
  desc 'Ensure Bluetooth Sharing is disabled for each local user.'

  only_if('No local user accounts found to audit') { !sharing_users.empty? }

  sharing_users.each do |username|
    describe command(%Q(/usr/bin/sudo -u #{username} /usr/bin/defaults -currentHost read com.apple.Bluetooth PrefKeyServicesEnabled)) do
      its('stdout.strip') { should eq '0' }
    end
  end
end

control 'sharing-07' do
  impact 1.0
  title 'Ensure Bonjour Advertising Services Is Disabled'
  desc 'Ensure Bonjour advertising services are disabled.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.mDNSResponder').objectForKey('NoMulticastAdvertisements').js")) do
    its('stdout.strip') { should eq 'true' }
  end
end
