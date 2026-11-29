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

control 'sharing-01' do
  impact 1.0
  title 'Ensure Screen Sharing Is Disabled'
  desc 'Ensure graphical Screen Sharing service is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.3.3.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.3.3.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe command('/bin/launchctl list') do
    its('exit_status') { should eq 0 }
    its('stdout') { should_not match(/\scom\.apple\.screensharing$/) }
  end
end

control 'sharing-02' do
  impact 1.0
  title 'Ensure File Sharing Is Disabled'
  desc 'Ensure local File Sharing service (SMB/AFP) is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.3.3.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.3.3.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe command('/bin/launchctl list') do
    its('exit_status') { should eq 0 }
    its('stdout') { should_not match(/\scom\.apple\.smbd$/) }
  end
end

control 'sharing-03' do
  impact 1.0
  title 'Ensure Printer Sharing Is Disabled'
  desc 'Ensure Printer Sharing (CUPS print server daemon) is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.3.3.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.3.3.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe command('/usr/sbin/cupsctl') do
    its('stdout') { should match(/_share_printers=0/) }
  end
end

control 'sharing-04' do
  impact 1.0
  title 'Ensure Remote Login Is Disabled'
  desc 'Ensure Remote Login (SSH server daemon) is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.3.3.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.3.3.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe launchd_service('com.openssh.sshd') do
    it { should_not be_running }
    it { should_not be_enabled }
  end
end

control 'sharing-05' do
  impact 1.0
  title 'Ensure Remote Management Is Disabled'
  desc 'Ensure Apple Remote Desktop (ARD) Remote Management is disabled and inactive.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.3.3.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.3.3.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe file('/Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd') do
    it { should_not exist }
  end

  describe command('/bin/ps -ef | /usr/bin/grep -E "[A]RDAgent"') do
    its('stdout.strip') { should be_empty }
  end
end

control 'sharing-06' do
  impact 1.0
  title 'Ensure Remote Apple Events Is Disabled'
  desc 'Ensure Remote Apple Events network inter-process messaging is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.3.3.6', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.3.3.6', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe command('/usr/sbin/systemsetup -getremoteappleevents') do
    its('stdout.strip') { should match(/Remote Apple Events:\s*Off/i) }
  end
end

control 'sharing-07' do
  impact 1.0
  title 'Ensure Internet Sharing Is Disabled'
  desc 'Ensure Internet Sharing NAT router routing feature is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.3.3.7', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.3.3.7', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  forced = macos_preference('com.apple.MCX', 'forceInternetSharingOff').value
  enabled = macos_plist('/Library/Preferences/SystemConfiguration/com.apple.nat.plist').params.dig('NAT', 'Enabled')
  describe 'Internet sharing effective state' do
    subject { forced == true || [nil, false, 0].include?(enabled) }
    it { should eq true }
  end
end

control 'sharing-08' do
  impact 1.0
  title 'Ensure Content Caching Is Disabled'
  desc 'Ensure peer-to-peer Apple Content Caching service is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.3.3.8', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.3.3.8', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe.one do
    describe macos_preference('com.apple.applicationaccess', 'allowContentCaching') do
      its('value') { should eq false }
    end
    describe macos_preference('com.apple.AssetCache', 'Activated') do
      its('value') { should eq false }
    end
  end
end

control 'sharing-09' do
  impact 1.0
  title 'Ensure Media Sharing Is Disabled'
  desc 'Ensure local Media Sharing service is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.3.3.9', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.3.3.9', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe macos_preference('com.apple.applicationaccess', 'allowMediaSharing') do
    its('value') { should eq false }
  end

  describe macos_preference('com.apple.applicationaccess', 'allowMediaSharingModification') do
    its('value') { should eq false }
  end

  local_users.each do |username|
    describe macos_preference('com.apple.amp.mediasharingd', 'home-sharing-enabled', username) do
      its('value') { should_not be_in [true, 1] }
    end
  end
end

control 'sharing-10' do
  impact 1.0
  title 'Ensure Bluetooth Sharing Is Disabled'
  desc 'Ensure receiving files via Bluetooth sharing is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.3.3.10', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.3.3.10', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  local_users.each do |username|
    describe command("/usr/bin/sudo -n -H -u #{Shellwords.escape(username)} /usr/bin/defaults -currentHost read com.apple.Bluetooth PrefKeyServicesEnabled") do
      its('exit_status') { should eq 0 }
      its('stdout.strip') { should eq '0' }
    end
  end
end

control 'sharing-11' do
  impact 1.0
  title 'Ensure Computer Name Does Not Contain PII or Protected Organizational Information'
  desc 'Review configured computer hostname and NetBIOS name to avoid personal information exposure.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.3.3.11', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.3.3.11', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe 'computer hostname and NetBIOS name' do
    it('requires manual review') do
      skip 'Verify that the configured Computer Name and HostName do not contain PII or protected organizational details.'
    end
  end
end
