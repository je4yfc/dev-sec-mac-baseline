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

title 'network settings'

control 'network-01' do
  impact 1.0
  title 'Ensure Firewall Is Enabled'
  desc 'Ensure the macOS application firewall is enabled.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.security.firewall').objectForKey('EnableFirewall').js")) do
    its('stdout.strip') { should eq 'true' }
  end

  describe command('/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate') do
    its('stdout') { should match(/State = [12]/) }
  end
end

control 'network-02' do
  impact 1.0
  title 'Ensure Firewall Stealth Mode Is Enabled'
  desc 'Ensure the macOS application firewall stealth mode is enabled.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.security.firewall').objectForKey('EnableStealthMode').js")) do
    its('stdout.strip') { should eq 'true' }
  end

  describe command('/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode') do
    its('stdout') { should match(/Firewall stealth mode is on/i) }
  end
end

control 'network-03' do
  impact 1.0
  title 'Ensure AirDrop Is Disabled When Not Actively Transferring Files'
  desc 'Ensure AirDrop is disabled via configuration profile when not needed.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowAirDrop').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end

control 'network-04' do
  impact 1.0
  title 'Ensure AirPlay Receiver Is Disabled'
  desc 'Ensure AirPlay Receiver is disabled via configuration profile.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowAirPlayIncomingRequests').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end
