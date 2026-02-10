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

title 'system settings'

time_server = input('time_server', value: 'time.apple.com')
time_zone = input('time_zone', value: 'UTC')
universal_control_disabled = input('universal_control_disabled', value: true)

control 'system-01' do
  impact 1.0
  title 'Ensure Set Time and Date Automatically Is Enabled'
  desc 'Ensure date and time are set automatically using network time.'

  describe command('/usr/sbin/systemsetup -getusingnetworktime') do
    its('stdout') { should match(/Network Time:\s+On/i) }
  end

  describe command('/usr/sbin/systemsetup -getnetworktimeserver') do
    its('stdout') { should match(/Network Time Server:\s+#{Regexp.escape(time_server)}/i) }
  end

  describe command('/usr/sbin/systemsetup -gettimezone') do
    its('stdout') { should match(/Time Zone:\s+#{Regexp.escape(time_zone)}/i) }
  end
end

control 'system-02' do
  impact 1.0
  title 'Ensure the Time Service Is Enabled'
  desc 'Ensure the timed service is enabled.'

  describe command('/bin/launchctl list | /usr/bin/grep -c com.apple.timed') do
    its('stdout.strip') { should satisfy { |v| v.to_i >= 1 } }
  end
end

control 'system-03' do
  impact 1.0
  title "Ensure 'Show Location Icon in Control Center when System Services Request Your Location' Is Enabled"
  desc 'Ensure the location services icon is shown in the menu bar when system services request location.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.locationmenu').objectForKey('ShowSystemServices').js")) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'system-04' do
  impact 1.0
  title 'Ensure Share Mac Analytics Is Disabled'
  desc 'Ensure sharing Mac analytics to Apple is disabled via configuration profile.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.SubmitDiagInfo').objectForKey('AutoSubmit').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end

control 'system-05' do
  impact 1.0
  title 'Ensure Improve Siri & Dictation Is Disabled'
  desc 'Ensure sharing Siri and dictation data to Apple is disabled via configuration profile.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.assistant.support').objectForKey('Siri Data Sharing Opt-In Status').js")) do
    its('stdout.strip') { should eq '2' }
  end
end

control 'system-06' do
  impact 1.0
  title 'Ensure Improve Assistive Voice Features Is Disabled'
  desc 'Ensure assistive voice feature data is not shared with Apple via configuration profile.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.Accessibility').objectForKey('AXSAudioDonationSiriImprovementEnabled').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end

control 'system-07' do
  impact 1.0
  title "Ensure 'Share with app developers' Is Disabled"
  desc 'Ensure sharing app analytics to Apple and developers is disabled via configuration profile.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowDiagnosticSubmission').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end

control 'system-08' do
  impact 1.0
  title 'Ensure Limit Ad Tracking Is Enabled'
  desc 'Ensure Apple personalized advertising is disabled via configuration profile.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowApplePersonalizedAdvertising').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end

control 'system-09' do
  impact 1.0
  title 'Ensure Gatekeeper Is Enabled'
  desc 'Ensure Gatekeeper is enabled for app assessments.'

  describe command('/usr/sbin/spctl --status') do
    its('stdout') { should match(/assessments enabled/i) }
  end
end

control 'system-10' do
  impact 1.0
  title 'Ensure FileVault Is Enabled'
  desc 'Ensure FileVault is enabled and cannot be disabled.'

  describe command('/usr/bin/fdesetup status') do
    its('stdout') { should match(/FileVault is On/i) }
  end

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.MCX').objectForKey('dontAllowFDEDisable').js")) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'system-11' do
  impact 1.0
  title 'Ensure an Administrator Password Is Required to Access System-Wide Preferences'
  desc 'Ensure system preference authorization requires an administrator password.'

  describe command(%q(/bin/bash -c 'authDBs=("system.preferences" "system.preferences.energysaver" "system.preferences.network" "system.preferences.printing" "system.preferences.sharing" "system.preferences.softwareupdate" "system.preferences.startupdisk" "system.preferences.timemachine"); result="1"; for section in "${authDBs[@]}"; do if [[ $(/usr/bin/security -q authorizationdb read "$section" | /usr/bin/xmllint -xpath "name(//*[contains(text(), '\''shared'\'')]/following-sibling::*[1])" -) != "false" ]]; then result="0"; fi; if [[ $(/usr/bin/security -q authorizationdb read "$section" | /usr/bin/xmllint -xpath "//*[contains(text(), '\''group'\'')]/following-sibling::*[1]/text()" -) != "admin" ]]; then result="0"; fi; if [[ $(/usr/bin/security -q authorizationdb read "$section" | /usr/bin/xmllint -xpath "name(//*[contains(text(), '\''authenticate-user'\'')]/following-sibling::*[1])" -) != "true" ]]; then result="0"; fi; if [[ $(/usr/bin/security -q authorizationdb read "$section" | /usr/bin/xmllint -xpath "name(//*[contains(text(), '\''session-owner'\'')]/following-sibling::*[1])" -) != "false" ]]; then result="0"; fi; done; echo $result')) do
    its('stdout.strip') { should eq '1' }
  end
end

control 'system-12' do
  impact 1.0
  title 'Ensure Screen Saver Corners Are Secure'
  desc 'Ensure screen saver hot corners are secured via configuration profile.'

  describe command(%q(/usr/bin/profiles -P -o stdout | /usr/bin/grep -Ec '"wvous-bl-corner" = 6|"wvous-br-corner" = 6|"wvous-tl-corner" = 6|"wvous-tr-corner" = 6')) do
    its('stdout.strip') { should eq '0' }
  end
end

control 'system-13' do
  impact 1.0
  title 'Audit Universal Control Settings'
  desc 'Ensure Universal Control is configured to the organization-required setting via configuration profile.'

  expected = universal_control_disabled ? 'true' : 'false'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.universalcontrol').objectForKey('Disable').js")) do
    its('stdout.strip') { should eq expected }
  end
end

control 'system-14' do
  impact 1.0
  title 'Ensure Help Apple Improve Search Is Disabled'
  desc 'Ensure Search Queries data sharing is disabled via configuration profile.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.assistant.support').objectForKey('Search Queries Data Sharing Status').js")) do
    its('stdout.strip') { should eq '2' }
  end
end

control 'system-15' do
  impact 1.0
  title 'Ensure Login Window Displays as Name and Password Is Enabled'
  desc 'Ensure the login window displays name and password.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.loginwindow').objectForKey('SHOWFULLNAME').js")) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'system-16' do
  impact 1.0
  title 'Ensure Show Password Hints Is Disabled'
  desc 'Ensure password hints are not displayed on the login window.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.loginwindow').objectForKey('RetriesUntilHint').js")) do
    its('stdout.strip') { should eq '0' }
  end
end

control 'system-17' do
  impact 1.0
  title "Ensure Users' Accounts Do Not Have a Password Hint"
  desc 'Ensure no local users have a password hint configured.'

  describe command('/usr/bin/dscl . -list /Users hint') do
    its('stdout.lines.count') { should eq 0 }
  end
end

control 'system-18' do
  impact 1.0
  title 'Ensure Guest Account Is Disabled'
  desc 'Ensure the Guest account is disabled.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "function run() { let pref1 = ObjC.unwrap($.NSUserDefaults.alloc.initWithSuiteName('com.apple.MCX').objectForKey('DisableGuestAccount')); let pref2 = ObjC.unwrap($.NSUserDefaults.alloc.initWithSuiteName('com.apple.MCX').objectForKey('EnableGuestAccount')); let pref3 = ObjC.unwrap($.NSUserDefaults.alloc.initWithSuiteName('com.apple.loginwindow').objectForKey('GuestEnabled')); if ((pref1 == 1 && pref2 == 0) || (pref3 == 0)) { return('true'); } return('false'); }")) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'system-19' do
  impact 1.0
  title 'Ensure Guest Access to Shared Folders Is Disabled'
  desc 'Ensure SMB guest access to shared folders is disabled.'

  describe command('/usr/sbin/sysadminctl -smbGuestAccess status') do
    its('stdout') { should match(/SMB guest access disabled/i) }
  end
end

control 'system-20' do
  impact 1.0
  title 'Audit Game Center Setting'
  desc 'Ensure Game Center is disabled via configuration profile.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('allowGameCenter').js")) do
    its('stdout.strip') { should eq 'false' }
  end
end

control 'system-21' do
  impact 1.0
  title 'Ensure On-Device Dictation Is Enabled'
  desc 'Ensure on-device-only dictation is enforced via configuration profile.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.applicationaccess').objectForKey('forceOnDeviceOnlyDictation').js")) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'system-22' do
  impact 1.0
  title 'Ensure Security Auditing Is Enabled'
  desc 'Ensure the auditd service is enabled.'

  describe command('/bin/launchctl list | /usr/bin/grep -i auditd') do
    its('stdout') { should match(/com\.apple\.auditd/i) }
  end
end

control 'system-23' do
  impact 1.0
  title 'Ensure Security Auditing Flags For User-Attributable Events Are Configured'
  desc 'Ensure audit_control flags include required user-attributable audit events.'

  flags_line = command("/usr/bin/grep -e '^flags:' /etc/security/audit_control").stdout.strip
  flags = flags_line.sub(/^flags:\s*/, '').split(/[,\s]+/).reject(&:empty?)
  required = %w[aa ad lo]
  failed_flags = %w[-ex -fm -fr -fw]
  has_failed_all = flags.include?('-all')
  has_failed = failed_flags.all? { |flag| flags.include?(flag) }

  describe flags do
    required.each do |flag|
      it { should include(flag) }
    end
  end

  describe 'failed audit flags' do
    it 'includes -all or all failed event flags' do
      expect(has_failed_all || has_failed).to eq(true)
    end
  end
end

control 'system-24' do
  impact 1.0
  title 'Ensure install.log Is Retained for 365 or More Days and No Maximum Size'
  desc 'Ensure install.log retention is at least 365 days and not capped by all_max.'

  describe command('/usr/bin/grep -i ttl /etc/asl/com.apple.install') do
    its('stdout') { should match(/ttl\s*=\s*\d+/i) }
  end

  describe command('/usr/bin/grep -i ttl /etc/asl/com.apple.install') do
    its('stdout') do
      should satisfy do |out|
        match = out.match(/ttl\s*=\s*(\d+)/i)
        match && match[1].to_i >= 365
      end
    end
  end

  describe command('/usr/bin/grep -i all_max= /etc/asl/com.apple.install') do
    its('stdout.strip') { should eq '' }
  end
end

control 'system-25' do
  impact 1.0
  title 'Ensure Security Auditing Retention Is Enabled'
  desc 'Ensure audit retention is at least 60 days or 5G.'

  expire_after = command("/usr/bin/grep -e '^expire-after' /etc/security/audit_control").stdout.strip

  describe expire_after do
    it { should match(/^expire-after\s*:/i) }
  end

  describe 'expire-after value' do
    it 'is at least 60d or 5G' do
      value = expire_after.split(':', 2)[1].to_s.strip
      days_ok = value.match?(/(\d+)\s*d/i) && value.match(/(\d+)\s*d/i)[1].to_i >= 60
      size_ok = value.match?(/(\d+)\s*g/i) && value.match(/(\d+)\s*g/i)[1].to_i >= 5
      expect(days_ok || size_ok).to eq(true)
    end
  end
end

control 'system-26' do
  impact 1.0
  title 'Ensure Access to Audit Records Is Controlled'
  desc 'Ensure audit records and configuration are owned by root:wheel and have restrictive permissions.'

  audit_control = '/etc/security/audit_control'
  only_if('audit_control is not present') { file(audit_control).exist? }

  describe file(audit_control) do
    it { should be_owned_by 'root' }
    its('group') { should eq 'wheel' }
    its('mode') { should cmp '0440' }
  end

  audit_dirs = command("/usr/bin/grep '^dir' #{audit_control} | /usr/bin/awk -F: '{print $2}'").stdout.split(/\s+/).reject(&:empty?)

  audit_dirs.each do |dir|
    next if dir.empty?

    describe file(dir) do
      it { should exist }
      it { should be_directory }
      it { should be_owned_by 'root' }
      its('group') { should eq 'wheel' }
    end

    files = command("/bin/ls -1 #{dir} 2>/dev/null").stdout.split(/\r?\n/).map(&:strip)
    files.reject(&:empty?).reject { |name| %w[current total].include?(name) }.each do |name|
      path = ::File.join(dir, name)
      describe file(path) do
        it { should be_file }
        it { should be_owned_by 'root' }
        its('group') { should eq 'wheel' }
        its('mode') { should cmp '0440' }
      end
    end
  end
end


control 'system-27' do
  impact 1.0
  title 'Ensure System Integrity Protection Status (SIP) Is Enabled'
  desc 'Ensure System Integrity Protection is enabled.'

  describe command('/usr/bin/csrutil status') do
    its('stdout') { should match(/System Integrity Protection status:\s+enabled\./i) }
  end
end

control 'system-28' do
  impact 1.0
  title 'Ensure Apple Mobile File Integrity (AMFI)'
  desc 'Ensure Apple Mobile File Integrity is enabled.'

  describe command('/usr/sbin/nvram -p | /usr/bin/grep -c "amfi_get_out_of_my_way=1"') do
    its('stdout.strip') { should eq '0' }
  end
end

control 'system-29' do
  impact 1.0
  title 'Ensure Signed System Volume (SSV) Is Enabled'
  desc 'Ensure authenticated root is enabled for Signed System Volume.'

  describe command('/usr/bin/csrutil authenticated-root status') do
    its('stdout') { should match(/Authenticated Root status:\s+enabled/i) }
  end
end

control 'system-30' do
  impact 1.0
  title 'Ensure a Separate Timestamp Is Enabled for Each User/tty Combo'
  desc 'Ensure sudo uses per-tty authentication timestamp records.'

  describe command(%q(/usr/bin/sudo -V | /usr/bin/grep -c "Type of authentication timestamp record: tty")) do
    its('stdout.strip') { should eq '1' }
  end
end

control 'system-31' do
  impact 1.0
  title 'Ensure the "root" Account Is Disabled'
  desc 'Ensure the root account is disabled and its shell is set to /usr/bin/false.'

  describe command(%q(/usr/bin/dscl . -read /Users/root AuthenticationAuthority 2>&1 | /usr/bin/grep -c "No such key: AuthenticationAuthority")) do
    its('stdout.strip') { should eq '1' }
  end

  describe command(%q(/usr/bin/dscl . -read /Users/root UserShell 2>&1 | /usr/bin/grep -c "/usr/bin/false")) do
    its('stdout.strip') { should eq '1' }
  end
end

control 'system-32' do
  impact 1.0
  title "Ensure an Administrator Account Cannot Login to Another User's Active and Locked Session"
  desc 'Ensure the screensaver authorization requires the session owner.'

  describe command(%q(/usr/bin/security authorizationdb read system.login.screensaver 2>&1 | /usr/bin/awk -F "[<>]" '$3=="authenticate-session-owner" { ++x } END { print x+0 }')) do
    its('stdout.strip') { should eq '1' }
  end
end

control 'system-33' do
  impact 1.0
  title 'Ensure the Guest Home Folder Does Not Exist'
  desc 'Ensure the /Users/Guest home folder does not exist.'

  describe file('/Users/Guest') do
    it { should_not exist }
  end
end

control 'system-34' do
  impact 1.0
  title 'Ensure XProtect Is Running and Updated'
  desc 'Ensure XProtect scans are enabled and update checks report a current version.'

  describe command('/usr/bin/xprotect status') do
    its('stdout') { should match(/XProtect launch scans:\s+enabled/i) }
    its('stdout') { should match(/XProtect background scans:\s+enabled/i) }
  end

  describe command('/usr/bin/xprotect check') do
    its('stdout') { should match(/Current update:\s+date:/i) }
    its('stdout') { should match(/version:\s*\d+/i) }
  end
end

control 'system-35' do
  impact 1.0
  title 'Ensure Logging Is Enabled for Sudo'
  desc 'Ensure sudo is configured to log allowed commands.'

  describe command(%q(/usr/bin/sudo -V | /usr/bin/grep -c "Log when a command is allowed by sudoers")) do
    its('stdout.strip') { should eq '1' }
  end
end

control 'system-36' do
  impact 1.0
  title 'Audit Show All Filename Extensions'
  desc 'Ensure all user accounts show filename extensions.'

  users_list = users.where { uid >= 501 }.usernames
  only_if('No local user accounts found to audit') { !users_list.empty? }

  users_list.each do |username|
    prefs = "/Users/#{username}/Library/Preferences/.GlobalPreferences.plist"
    describe command(%Q(/usr/bin/sudo -u #{username} /usr/bin/defaults read #{prefs} AppleShowAllExtensions)) do
      its('stdout.strip') { should eq '1' }
    end
  end
end

control 'system-37' do
  impact 1.0
  title 'Ensure Secure Keyboard Entry Terminal.app Is Enabled'
  desc 'Ensure Terminal Secure Keyboard Entry is enabled via configuration profile.'

  describe command(%q(/usr/bin/osascript -l JavaScript -e "$.NSUserDefaults.alloc.initWithSuiteName('com.apple.Terminal').objectForKey('SecureKeyboardEntry').js")) do
    its('stdout.strip') { should eq 'true' }
  end
end
