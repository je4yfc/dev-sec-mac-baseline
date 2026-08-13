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

control 'security-01' do
  impact 1.0
  title 'Ensure Location Services Is Enabled'
  desc 'Ensure CoreLocation Location Services facility is enabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.6.1.1'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.locationmenu').objectForKey('LocationServicesEnabled').js")) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'security-02' do
  impact 1.0
  title "Ensure 'Show Location Icon in Control Center when System Services Request Your Location' Is Enabled"
  desc 'Ensure location indicator icon appears in Control Center when system services access location.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.6.1.2'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.locationmenu').objectForKey('ShowSystemServices').js")) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'security-03' do
  impact 1.0
  title 'Audit Location Services Access'
  desc 'Review applications allowed to query Location Services.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.6.1.3'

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
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.6.2.1'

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
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.6.3.1'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SubmitDiagInfo').objectForKey('AutoSubmit').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end

control 'security-06' do
  impact 1.0
  title 'Ensure Improve Siri & Dictation Is Disabled'
  desc 'Ensure Siri & Dictation audio data sharing with Apple is disabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.6.3.2'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.assistant.support').objectForKey('Siri Data Sharing Opt-In Status').js")) do
    its('stdout.strip') { should eq '2' }
  end
end

control 'security-07' do
  impact 1.0
  title 'Ensure Improve Assistive Voice Features Is Disabled'
  desc 'Ensure Assistive Voice speech sample sharing with Apple is disabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.6.3.3'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.accessibility').objectForKey('AXAssistiveVoiceImprovementOptIn').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end

control 'security-08' do
  impact 1.0
  title "Ensure 'Share with app developers' Is Disabled"
  desc 'Ensure crash log data sharing with third-party app developers is disabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.6.3.4'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SubmitDiagInfo').objectForKey('AutoSubmitThirdParty').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end

control 'security-09' do
  impact 1.0
  title 'Ensure Share iCloud Analytics Is Disabled'
  desc 'Ensure iCloud account usage analytics submission to Apple is disabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.6.3.5'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SubmitDiagInfo').objectForKey('ShareiCloudAnalytics').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end

control 'security-10' do
  impact 1.0
  title 'Ensure Limit Ad Tracking Is Enabled'
  desc 'Ensure Apple personalized advertising tracking is disabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.6.4'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowApplePersonalizedAdvertising').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end

control 'security-11' do
  impact 1.0
  title 'Ensure Gatekeeper Is Enabled'
  desc 'Ensure Gatekeeper application signature assessment is active.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.6.5'

  describe command('/usr/sbin/spctl --status') do
    its('stdout') { should match(/assessments enabled/i) }
  end
end

control 'security-12' do
  impact 1.0
  title 'Ensure FileVault Is Enabled'
  desc 'Ensure FileVault full disk encryption is active on root volume.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.6.6'

  describe command('/usr/bin/fdesetup status') do
    its('stdout') { should match(/FileVault is On/i) }
  end
end

control 'security-13' do
  impact 1.0
  title 'Audit Lockdown Mode'
  desc 'Review Lockdown Mode state on user accounts.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.6.7'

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
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.6.8'

  describe command('/usr/bin/security authorizationdb read system.preferences 2>/dev/null') do
    its('stdout') { should match(/<key>shared<\/key>\s*<false\/>/) }
  end
end

control 'security-15' do
  impact 1.0
  title 'Ensure Home Folders Are Secure'
  desc 'Ensure user home directories have permissions 700 or 750.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 5.1.1'

  user_homes = command('/usr/bin/dscl . -readall /Users NFSHomeDirectory 2>/dev/null').stdout.scan(%r{NFSHomeDirectory:\s*(/Users/[^\s]+)})

  user_homes.flatten.each do |home|
    next unless File.directory?(home)

    describe file(home) do
      it { should_not be_readable.by('other') }
      it { should_not be_writable.by('other') }
      it { should_not be_executable.by('other') }
    end
  end
end

control 'security-16' do
  impact 1.0
  title 'Ensure System Integrity Protection Status (SIP) Is Enabled'
  desc 'Ensure System Integrity Protection kernel integrity protection is active.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 5.1.2'

  describe command('/usr/bin/csrutil status') do
    its('stdout') { should match(/System Integrity Protection status:\s*enabled/i) }
  end
end

control 'security-17' do
  impact 1.0
  title 'Ensure Apple Mobile File Integrity (AMFI) Is Enabled'
  desc 'Ensure Apple Mobile File Integrity code signing enforcement is active.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 5.1.3'

  describe command('/usr/sbin/nvram boot-args 2>/dev/null') do
    its('stdout') { should_not match(/amfi_get_out_of_my_way=1/) }
  end
end

control 'security-18' do
  impact 1.0
  title 'Ensure Signed System Volume (SSV) Is Enabled'
  desc 'Ensure Signed System Volume cryptographic verification is active.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 5.1.4'

  describe command('/usr/bin/csrutil authenticated-root status') do
    its('stdout') { should match(/authenticated root status:\s*enabled/i) }
  end
end

control 'security-19' do
  impact 1.0
  title 'Ensure Appropriate Permissions Are Enabled for System Wide Applications'
  desc 'Ensure applications in /Applications are not world-writable.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 5.1.5'

  describe command('/usr/bin/find /Applications -maxdepth 3 -type d -perm -0002 2>/dev/null') do
    its('stdout.strip') { should be_empty }
  end
end

control 'security-20' do
  impact 1.0
  title 'Ensure No World Writable Folders Exist in the System Folder'
  desc 'Ensure no world-writable directories exist under /System.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 5.1.6'

  describe command('/usr/bin/find /System -type d -perm -0002 2>/dev/null') do
    its('stdout.strip') { should be_empty }
  end
end

control 'security-21' do
  impact 1.0
  title 'Ensure No World Writable Folders Exist in the Library Folder'
  desc 'Ensure no world-writable directories exist under /Library.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 5.1.7'

  describe command('/usr/bin/find /Library -type d -perm -0002 2>/dev/null | grep -v "/Caches"') do
    its('stdout.strip') { should be_empty }
  end
end

control 'security-22' do
  impact 1.0
  title 'Ensure All Internal User Storage APFS Volumes Are Encrypted'
  desc 'Ensure internal user storage volumes are encrypted with FileVault / APFS encryption.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.1.0, recommendation 5.3.1'

  describe command('/usr/sbin/diskutil apfs list 2>/dev/null') do
    its('stdout') { should match(/FileVault:\s*Yes|Encrypted:\s*Yes/i) }
  end
end

control 'security-23' do
  impact 1.0
  title 'Ensure All APFS and HFS+ External User Storage Volumes Are Encrypted'
  desc 'Ensure external APFS and HFS+ user storage volumes are encrypted.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.1.0, recommendation 5.3.2'

  describe 'external storage volume encryption' do
    it('requires manual review') do
      skip 'Verify that connected external APFS and HFS+ volumes use FileVault / APFS encryption.'
    end
  end
end

control 'security-24' do
  impact 1.0
  title 'Audit Connected FAT32 and ExFAT Drives'
  desc 'Review connected FAT32 and ExFAT unencrypted removable drives.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.1.0, recommendation 5.3.3'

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
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 5.4'

  describe command('/usr/bin/sudo -V 2>/dev/null') do
    its('stdout') { should match(/Authentication timestamp timeout:\s*0/i) }
  end
end

control 'security-26' do
  impact 1.0
  title 'Ensure a Separate Timestamp Is Enabled for Each User/tty Combo'
  desc 'Ensure sudo requires authentication per user and tty session (tty_tickets enabled).'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 5.5'

  describe command('/usr/bin/sudo -V 2>/dev/null') do
    its('stdout') { should_not match(/tty_tickets disabled/i) }
  end
end

control 'security-27' do
  impact 1.0
  title 'Ensure the "root" Account Is Disabled'
  desc 'Ensure directory services root user account remains disabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 5.6'

  describe command('/usr/bin/dscl . -read /Users/root AuthenticationAuthority 2>/dev/null') do
    its('stdout') { should match(/No such key|DisabledUser/i) }
  end
end

control 'security-28' do
  impact 1.0
  title "Ensure an Administrator Account Cannot Login to Another User's Active and Locked Session"
  desc 'Ensure fast user switching / admin session unlock for active user sessions is restricted.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 5.7'

  describe file('/etc/pam.d/screensaver') do
    its('content') { should_not match(/pam_sacl\.so/) }
  end
end

control 'security-29' do
  impact 1.0
  title 'Ensure a Login Window Banner Exists'
  desc 'Ensure PolicyBanner warning banner exists in /Library/Security.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 5.8'

  describe.one do
    describe file('/Library/Security/PolicyBanner.txt') do
      it { should exist }
      it { should be_file }
    end
    describe file('/Library/Security/PolicyBanner.rtf') do
      it { should exist }
      it { should be_file }
    end
  end
end

control 'security-30' do
  impact 1.0
  title 'Ensure the Guest Home Folder Does Not Exist'
  desc 'Ensure Guest user home directory /Users/Guest does not exist.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 5.9'

  describe file('/Users/Guest') do
    it { should_not exist }
  end
end

control 'security-31' do
  impact 1.0
  title 'Ensure XProtect Is Running and Updated'
  desc 'Ensure XProtect malware definition signatures are active and updated.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 5.10'

  describe command('/bin/launchctl list') do
    its('stdout') { should match(/com\.apple\.xprotect/i) }
  end
end

control 'security-32' do
  impact 1.0
  title 'Ensure Logging Is Enabled for Sudo'
  desc 'Ensure sudo command execution is logged to syslog / system log.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 5.11'

  describe command('/usr/bin/sudo -V 2>/dev/null') do
    its('stdout') { should match(/Syslog facility for authentication messages/i) }
  end
end
