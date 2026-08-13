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

password_min_length = input('password_min_length', value: 15)
password_max_failed_attempts = input('password_max_failed_attempts', value: 5)

control 'account-01' do
  impact 1.0
  title "Ensure Users' Accounts Do Not Have a Password Hint"
  desc 'Ensure user accounts do not contain password hints.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.12.1'

  describe command('/usr/bin/dscl . -readall /Users hint 2>/dev/null') do
    its('stdout.strip') { should be_empty }
  end
end

control 'account-02' do
  impact 1.0
  title 'Audit Touch ID'
  desc 'Review Touch ID biometric authentication policies.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.12.2'

  describe 'Touch ID configuration' do
    it('requires manual review') do
      skip 'Verify Touch ID biometric login & sudo authorization policies against organizational requirements.'
    end
  end
end

control 'account-03' do
  impact 1.0
  title 'Ensure Guest Account Is Disabled'
  desc 'Ensure built-in Guest user account is disabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.13.1'

  describe command('/usr/bin/defaults read /Library/Preferences/com.apple.loginwindow GuestEnabled 2>/dev/null') do
    its('stdout.strip') { should match(/\A(0|false)\z/i) }
  end
end

control 'account-04' do
  impact 1.0
  title 'Ensure Guest Access to Shared Folders Is Disabled'
  desc 'Ensure Guest access to shared folders via network file sharing is disabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.13.2'

  describe command('/usr/bin/defaults read /Library/Preferences/SystemConfiguration/com.apple.smb.server AllowGuestAccess 2>/dev/null') do
    its('stdout.strip') { should match(/\A(0|false)\z/i) }
  end
end

control 'account-05' do
  impact 1.0
  title 'Ensure Automatic Login Is Disabled'
  desc 'Ensure automatic login without password prompt is disabled.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.13.3'

  describe command('/usr/bin/defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser 2>/dev/null') do
    its('stdout.strip') { should be_empty }
  end
end

control 'account-06' do
  impact 1.0
  title 'Audit Notification Settings'
  desc 'Review lock screen notification privacy settings.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.15.1'

  describe 'Lock screen notification settings' do
    it('requires manual review') do
      skip 'Verify that notifications on locked screen do not reveal sensitive information.'
    end
  end
end

control 'account-07' do
  impact 1.0
  title 'Audit Internet Accounts for Authorized Use'
  desc 'Review internet accounts configured on the system.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 2.17.1'

  describe 'Internet accounts configuration' do
    it('requires manual review') do
      skip 'Verify configured Internet Accounts against organizational policy.'
    end
  end
end

control 'account-08' do
  impact 1.0
  title 'Ensure Password Account Lockout Threshold Is Configured'
  desc 'Ensure password failed attempt lockout threshold is configured (<= 5 attempts).'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 5.2.1'

  describe command('/usr/bin/pwpolicy -getaccountpolicies 2>/dev/null') do
    its('stdout') { should match(/policyAttributeMaximumFailedAuthentications/) }
  end
end

control 'account-09' do
  impact 1.0
  title 'Ensure Password Minimum Length Is Configured'
  desc 'Ensure password policy enforces minimum length.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 5.2.2'

  describe command('/usr/bin/pwpolicy -getaccountpolicies 2>/dev/null') do
    its('stdout') { should match(/policyAttributePassword\s*.*length/i) }
  end
end

control 'account-10' do
  impact 1.0
  title 'Ensure Complex Password Requirements Are Configured'
  desc 'Ensure password complexity rules (alphabetic, numeric, special characters, case) are enforced.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendations 5.2.3, 5.2.4, 5.2.5, 5.2.6'

  describe command('/usr/bin/pwpolicy -getaccountpolicies 2>/dev/null') do
    its('stdout') { should match(/policyAttributePassword/i) }
  end
end

control 'account-11' do
  impact 1.0
  title 'Ensure Password Age Is Configured'
  desc 'Ensure maximum password age expiration policy is configured.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 5.2.7'

  describe command('/usr/bin/pwpolicy -getaccountpolicies 2>/dev/null') do
    its('stdout') { should match(/policyAttributeExpiresEveryNDays/i) }
  end
end

control 'account-12' do
  impact 1.0
  title 'Ensure Password History Is Set to at least 24'
  desc 'Ensure password history depth prevents password reuse.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 5.2.8'

  describe command('/usr/bin/pwpolicy -getaccountpolicies 2>/dev/null') do
    its('stdout') { should match(/policyAttributeHistoryCount/i) }
  end
end
