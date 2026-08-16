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

time_server = input('time_server', value: 'time.apple.com')

control 'network-01' do
  impact 1.0
  title 'Ensure Firewall Is Enabled'
  desc 'Ensure Application Layer Firewall (ALF) is enabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.2.1'

  describe command('/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate') do
    its('stdout') { should match(/State\s*=\s*(1|2|enabled)/i) }
  end
end

control 'network-02' do
  impact 1.0
  title 'Ensure Firewall Stealth Mode Is Enabled'
  desc 'Ensure Firewall is set to stealth mode to drop unsolicited network discovery probes.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.2.2'

  describe command('/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode') do
    its('stdout') { should match(/Stealth mode enabled/i) }
  end
end

control 'network-03' do
  impact 1.0
  title 'Ensure AirDrop Is Disabled When Not Actively Transferring Files'
  desc 'Ensure AirDrop file discovery is disabled when not in active use.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.3.1.1'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowAirDrop').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end

control 'network-04' do
  impact 1.0
  title 'Ensure AirPlay Receiver Is Disabled'
  desc 'Ensure AirPlay Receiver screen sharing from other devices is disabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.3.1.2'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowAirPlayIncomingRequests').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end

control 'network-05' do
  impact 1.0
  title 'Ensure Set Time and Date Automatically Is Enabled'
  desc 'Ensure date and time synchronization is enabled with an authoritative network time server.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.3.2.1'

  describe command('/usr/sbin/systemsetup -getusingnetworktime') do
    its('stdout.strip') { should match(/Network Time:\s*On/i) }
  end

  if !time_server.nil? && !time_server.empty?
    describe command('/usr/sbin/systemsetup -getnetworktimeserver') do
      its('stdout.strip') { should include time_server }
    end
  end
end

control 'network-06' do
  impact 1.0
  title 'Ensure the Time Service Is Enabled'
  desc 'Ensure the timed daemon is running to maintain accurate system clock.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.3.2.2'

  describe launchd_service('com.apple.timed') do
    it { should be_running }
    it { should be_enabled }
  end
end

control 'network-07' do
  impact 1.0
  title 'Ensure Bonjour Advertising Services Is Disabled'
  desc 'Ensure mDNSResponder multicast DNS advertisement service is disabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 4.1'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.mDNSResponder').objectForKey('NoMulticastAdvertisements').js")) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'network-08' do
  impact 1.0
  title 'Ensure HTTP Server Is Disabled'
  desc 'Ensure built-in Apache HTTP server daemon is not running.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 4.2'

  describe launchd_service('org.apache.httpd') do
    it { should_not be_running }
    it { should_not be_enabled }
  end
end

control 'network-09' do
  impact 1.0
  title 'Ensure NFS Server Is Disabled'
  desc 'Ensure built-in Network File System (NFS) server daemon is not running.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 4.3'

  describe launchd_service('com.apple.nfsd') do
    it { should_not be_running }
    it { should_not be_enabled }
  end
end
