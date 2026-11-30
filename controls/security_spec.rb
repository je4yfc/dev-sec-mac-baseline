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

control 'security-01' do
  impact 1.0
  title 'Ensure Location Services Is Enabled'
  desc 'Ensure CoreLocation Location Services facility is enabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.6.1.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.6.1.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe macos_preference('com.apple.locationd', 'LocationServicesEnabled', '_locationd') do
    its('value') { should be_in [true, 1] }
  end

  describe launchd_service('com.apple.locationd') do
    it { should be_running }
  end
end

control 'security-02' do
  impact 1.0
  title "Ensure 'Show Location Icon in Control Center when System Services Request Your Location' Is Enabled"
  desc 'Ensure location indicator icon appears in Control Center when system services access location.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.6.1.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.6.1.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe macos_preference('com.apple.locationmenu', 'ShowSystemServices') do
    its('value') { should eq true }
  end
end

control 'security-03' do
  impact 1.0
  title 'Audit Location Services Access'
  desc 'Review applications allowed to query Location Services.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.6.1.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.6.1.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe 'Location Services application access' do
    it('requires manual review') do
      skip 'Review locationd clients.plist against authorized organizational application list.'
    end
  end
end

control 'security-04' do
  impact 1.0
  title 'Audit Full Disk Access for Applications'
  desc 'Review applications granted TCC Full Disk Access permissions.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.6.2.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.6.2.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe 'TCC Full Disk Access grants' do
    it('requires manual review') do
      skip 'Review TCC.db Full Disk Access client list against authorized application baseline.'
    end
  end
end

control 'security-05' do
  impact 1.0
  title 'Ensure Share Mac Analytics Is Disabled'
  desc 'Ensure diagnostic and usage data submission to Apple is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.6.3.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.6.3.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.SubmitDiagInfo', 'AutoSubmit') do
    its('value') { should eq false }
  end
end

control 'security-06' do
  impact 1.0
  title 'Ensure Improve Siri & Dictation Is Disabled'
  desc 'Ensure Siri & Dictation audio data sharing with Apple is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.6.3.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.6.3.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.assistant.support', 'Siri Data Sharing Opt-In Status') do
    its('value') { should eq 2 }
  end
end

control 'security-07' do
  impact 1.0
  title 'Ensure Improve Assistive Voice Features Is Disabled'
  desc 'Ensure Assistive Voice speech sample sharing with Apple is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.6.3.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.6.3.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.Accessibility', 'AXSAudioDonationSiriImprovementEnabled') do
    its('value') { should eq false }
  end
end

control 'security-08' do
  impact 1.0
  title "Ensure 'Share with app developers' Is Disabled"
  desc 'Ensure crash log data sharing with third-party app developers is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.6.3.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.6.3.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.applicationaccess', 'allowDiagnosticSubmission') do
    its('value') { should eq false }
  end
end

control 'security-09' do
  impact 1.0
  title 'Ensure Share iCloud Analytics Is Disabled'
  desc 'Ensure iCloud account usage analytics submission to Apple is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.6.3.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.6.3.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe 'Organizational review' do
    skip 'Review Share iCloud Analytics in Privacy and Security > Analytics and Improvements; no reliable native audit key is documented.'
  end
end

control 'security-10' do
  impact 1.0
  title 'Ensure Limit Ad Tracking Is Enabled'
  desc 'Ensure Apple personalized advertising tracking is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.6.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.6.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe macos_preference('com.apple.applicationaccess', 'allowApplePersonalizedAdvertising') do
    its('value') { should eq false }
  end
end

control 'security-11' do
  impact 1.0
  title 'Ensure Gatekeeper Is Enabled'
  desc 'Ensure Gatekeeper application signature assessment is active.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.6.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.6.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe command('/usr/sbin/spctl --status') do
    its('stdout') { should match(/assessments enabled/i) }
  end
end

control 'security-12' do
  impact 1.0
  title 'Ensure FileVault Is Enabled and Cannot Be Disabled'
  desc 'Ensure FileVault full disk encryption is active on root volume.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.6.6', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.6.6', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe command('/usr/bin/fdesetup status') do
    its('exit_status') { should eq 0 }
    its('stdout') { should match(/FileVault is On/) }
  end

  describe macos_preference('com.apple.MCX', 'dontAllowFDEDisable') do
    its('value') { should eq true }
  end
end

control 'security-13' do
  impact 1.0
  title 'Audit Lockdown Mode'
  desc 'Review Lockdown Mode state on user accounts.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.6.7', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.6.7', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe 'Lockdown Mode state' do
    it('requires manual review') do
      skip 'Verify whether Lockdown Mode is enabled for high-risk target user profiles.'
    end
  end
end

control 'security-14' do
  impact 1.0
  title 'Ensure an Administrator Password Is Required to Access System-Wide Preferences'
  desc 'Ensure administrator credentials are required to modify system configuration.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.6.8', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.6.8', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  %w(system.preferences system.preferences.energysaver system.preferences.network system.preferences.printing
     system.preferences.sharing system.preferences.softwareupdate system.preferences.startupdisk system.preferences.timemachine).each do |right|
    result = command("/usr/bin/security authorizationdb read #{right}")
    describe result do
      its('exit_status') { should eq 0 }
    end
    describe xml(content: result.stdout) do
      its('name(plist/dict/key[text()="shared"]/following-sibling::*[1])') { should eq ['false'] }
      its('plist/dict/key[text()="group"]/following-sibling::*[1]') { should eq ['admin'] }
      its('name(plist/dict/key[text()="authenticate-user"]/following-sibling::*[1])') { should eq ['true'] }
      its('name(plist/dict/key[text()="session-owner"]/following-sibling::*[1])') { should eq ['false'] }
    end
  end
end

control 'security-15' do
  impact 1.0
  title 'Ensure Home Folders Are Secure'
  desc 'Ensure user home directories have permissions 700, 710, or 711.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.1.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.1.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  local_users.each do |username|
    describe directory(user(username).home) do
      it { should exist }
      its('mode') { should be_in [0o700, 0o710, 0o711] }
    end
  end
end

control 'security-16' do
  impact 1.0
  title 'Ensure System Integrity Protection Status (SIP) Is Enabled'
  desc 'Ensure System Integrity Protection kernel integrity protection is active.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.1.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.1.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe command('/usr/bin/csrutil status') do
    its('stdout') { should match(/System Integrity Protection status:\s*enabled/i) }
  end
end

control 'security-17' do
  impact 1.0
  title 'Ensure Apple Mobile File Integrity (AMFI) Is Enabled'
  desc 'Ensure Apple Mobile File Integrity code signing enforcement is active.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.1.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.1.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe command('/usr/sbin/nvram -p') do
    its('exit_status') { should eq 0 }
    its('stdout') { should_not match(/amfi_get_out_of_my_way=1/) }
  end
end

control 'security-18' do
  impact 1.0
  title 'Ensure Signed System Volume (SSV) Is Enabled'
  desc 'Ensure Signed System Volume cryptographic verification is active.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.1.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.1.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe command('/usr/bin/csrutil authenticated-root status') do
    its('stdout') { should match(/authenticated root status:\s*enabled/i) }
  end
end

control 'security-19' do
  impact 1.0
  title 'Ensure Appropriate Permissions Are Enabled for System Wide Applications'
  desc 'Ensure applications in /Applications are not world-writable.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.1.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.1.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe command("/usr/bin/find /System/Volumes/Data/Applications -type d -iname '*.app' -perm -0002 ! -path '*/Xcode.app*' -print") do
    its('exit_status') { should eq 0 }
    its('stdout.strip') { should be_empty }
  end
end

control 'security-20' do
  impact 1.0
  title 'Ensure No World Writable Folders Exist in the System Folder'
  desc 'Ensure no world-writable directories exist under /System.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.1.6', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.1.6', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  scan = macos_directory_scan('/System/Volumes/Data/System', "-perm -0002 ! -path '*/downloadDir*' ! -path '*/locks*'")
  describe scan do
    its('paths') { should be_empty }
    its('errors') { should be_empty }
  end
end

control 'security-21' do
  impact 1.0
  title 'Ensure No World Writable Folders Exist in the Library Folder'
  desc 'Ensure no world-writable directories exist under /Library.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.1.7', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.1.7', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  scan = macos_directory_scan('/Library', "-perm -0002 ! -perm -1000 ! -xattrname com.apple.rootless ! -path '/Library/AppStore*'")
  describe scan do
    its('paths') { should be_empty }
    its('errors') { should be_empty }
  end
end

control 'security-22' do
  impact 1.0
  title 'Ensure All Internal User Storage APFS Volumes Are Encrypted'
  desc 'Ensure internal user storage volumes are encrypted with FileVault / APFS encryption.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.3.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.3.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  volumes = macos_volumes.user_storage_volumes('internal')
  describe volumes do
    it { should_not be_empty }
  end
  volumes.each do |volume|
    describe volume['DeviceIdentifier'] do
      subject { volume['FileVault'] }
      it { should eq true }
    end
  end
end

control 'security-23' do
  impact 1.0
  title 'Ensure All APFS and HFS+ External User Storage Volumes Are Encrypted'
  desc 'Ensure external APFS and HFS+ user storage volumes are encrypted.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.3.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.3.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  volumes = macos_volumes.user_storage_volumes('external')
  only_if('External APFS or HFS+ user volumes connected') { !volumes.empty? }
  volumes.each do |volume|
    describe volume['DeviceIdentifier'] do
      subject { volume['FileVault'] }
      it { should eq true }
    end
  end
end

control 'security-24' do
  impact 1.0
  title 'Audit Connected FAT32 and ExFAT Drives'
  desc 'Review connected FAT32 and ExFAT unencrypted removable drives.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.3.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.3.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe 'connected FAT32 and ExFAT drives' do
    it('requires manual review') do
      skip 'Verify connected FAT32 and ExFAT external drives against data security policies.'
    end
  end
end

control 'security-25' do
  impact 1.0
  title 'Ensure the Sudo Timeout Period Is Set to Zero'
  desc 'Ensure sudo password caching timeout period is set to 0.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe command('/usr/bin/sudo -V') do
    its('exit_status') { should eq 0 }
    its('stdout') { should match(/^Authentication timestamp timeout:\s*0(?:\.0+)? minutes$/) }
  end
  describe directory('/etc/sudoers.d') do
    its('owner') { should eq 'root' }
    its('group') { should eq 'wheel' }
  end
end

control 'security-26' do
  impact 1.0
  title 'Ensure a Separate Timestamp Is Enabled for Each User/tty Combo'
  desc 'Ensure sudo requires authentication per user and tty session (tty_tickets enabled).'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe command('/usr/bin/sudo -V') do
    its('exit_status') { should eq 0 }
    its('stdout') { should match(/^Type of authentication timestamp record: tty$/) }
  end
end

control 'security-27' do
  impact 1.0
  title 'Ensure the "root" Account Is Disabled'
  desc 'Ensure directory services root user account remains disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.6', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.6', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  result = command('/usr/bin/dscl . -read /Users/root AuthenticationAuthority')
  describe(result.stdout + result.stderr) do
    it { should match(/No such key: AuthenticationAuthority|DisabledUser/) }
  end
end

control 'security-28' do
  impact 1.0
  title "Ensure an Administrator Account Cannot Login to Another User's Active and Locked Session"
  desc 'Ensure fast user switching / admin session unlock for active user sessions is restricted.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.7', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.7', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe command('/usr/bin/security authorizationdb read system.login.screensaver') do
    its('exit_status') { should eq 0 }
    its('stdout') { should match(%r{<string>authenticate-session-owner</string>}) }
  end
end

control 'security-29' do
  impact 1.0
  title 'Ensure a Login Window Banner Exists'
  desc 'Ensure PolicyBanner warning banner exists in /Library/Security.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.8', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.8', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  banners = %w(txt rtf).map { |extension| file("/Library/Security/PolicyBanner.#{extension}") }
  describe 'Readable nonempty login banner' do
    subject do
      banners.any? do |banner|
        banner.file? && banner.size.positive? && banner.readable?('others', nil) && !banner.writable?('others', nil)
      end
    end
    it { should eq true }
  end
end

control 'security-30' do
  impact 1.0
  title 'Ensure the Guest Home Folder Does Not Exist'
  desc 'Ensure Guest user home directory /Users/Guest does not exist.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.9', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.9', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe file('/Users/Guest') do
    it { should_not exist }
  end
end

control 'security-31' do
  impact 1.0
  title 'Ensure XProtect Is Running and Updated'
  desc 'Ensure XProtect malware definition signatures are active and updated.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.10', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.10', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe command('/usr/bin/xprotect status') do
    its('exit_status') { should eq 0 }
    its('stdout') { should match(/^XProtect launch scans: enabled$/) }
    its('stdout') { should match(/^XProtect background scans: enabled$/) }
  end
  installed = command('/usr/bin/xprotect version')
  available = command('/usr/bin/xprotect check')
  describe installed do
    its('exit_status') { should eq 0 }
  end
  describe available do
    its('exit_status') { should eq 0 }
  end
  describe 'Installed XProtect version matches the available update' do
    subject { installed.stdout[/Version:\s*(\d+)/, 1] }
    it { should_not be_nil }
    it { should eq available.stdout[/version:\s*(\d+)/, 1] }
  end
end

control 'security-32' do
  impact 1.0
  title 'Ensure Logging Is Enabled for Sudo'
  desc 'Ensure sudo command execution is logged to syslog / system log.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.11', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.11', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe command('/usr/bin/sudo -V') do
    its('exit_status') { should eq 0 }
    its('stdout') { should match(/^Log when a command is allowed by sudoers$/) }
  end
end
