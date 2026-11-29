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

password_min_length = input('password_min_length', value: 15)
password_max_failed_attempts = input('password_max_failed_attempts', value: 5)

password_policy_result = command('/usr/bin/pwpolicy -getaccountpolicies')
password_policy = xml(content: password_policy_result.stdout.sub(/\A.*?(?=<\?xml)/m, ''))
parameter_xpath = '//dict[key="policyParameters"]/dict'

control 'account-01' do
  impact 1.0
  title "Ensure Users' Accounts Do Not Have a Password Hint"
  desc 'Ensure user accounts do not contain password hints.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.12.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.12.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe command('/usr/bin/dscl . -list /Users hint') do
    its('exit_status') { should eq 0 }
    its('stdout') { should_not match(/^\S+[\t ]+\S+/) }
  end
end

control 'account-02' do
  impact 1.0
  title 'Audit Touch ID'
  desc 'Review Touch ID biometric authentication policies.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.12.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.12.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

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
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.13.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.13.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe.one do
    describe macos_preference('com.apple.loginwindow', 'GuestEnabled') do
      its('value') { should eq false }
    end
    describe 'Managed Guest restrictions' do
      subject do
        [macos_preference('com.apple.MCX', 'DisableGuestAccount').value,
         macos_preference('com.apple.MCX', 'EnableGuestAccount').value]
      end
      it { should eq [true, false] }
    end
  end
end

control 'account-04' do
  impact 1.0
  title 'Ensure Guest Access to Shared Folders Is Disabled'
  desc 'Ensure Guest access to shared folders via network file sharing is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.13.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.13.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe command('/usr/sbin/sysadminctl -smbGuestAccess status') do
    its('exit_status') { should eq 0 }
    its('stderr') { should match(/SMB guest access disabled/i) }
  end
end

control 'account-05' do
  impact 1.0
  title 'Ensure Automatic Login Is Disabled'
  desc 'Ensure automatic login without password prompt is disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.13.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.13.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe.one do
    describe macos_preference('com.apple.loginwindow', 'com.apple.login.mcx.DisableAutoLoginClient') do
      its('value') { should eq true }
    end
    describe macos_preference('com.apple.loginwindow', 'autoLoginUser') do
      its('value') { should be_nil }
    end
  end
end

control 'account-06' do
  impact 1.0
  title 'Audit Notification Settings'
  desc 'Review lock screen notification privacy settings.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.15.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.15.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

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
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.17.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.17.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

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
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.2.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.2.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe password_policy_result do
    its('exit_status') { should eq 0 }
  end
  describe password_policy["#{parameter_xpath}/key[text()='policyAttributeMaximumFailedAuthentications']/following-sibling::*[1][self::integer]"].map(&:to_i) do
    it { should_not be_empty }
    it { should all be_between(1, password_max_failed_attempts) }
  end
  describe password_policy["#{parameter_xpath}/key[text()='autoEnableInSeconds']/following-sibling::*[1][self::integer]"].map(&:to_i) do
    it { should_not be_empty }
    it { should all be >= 900 }
  end
end

control 'account-09' do
  impact 1.0
  title 'Ensure Password Minimum Length Is Configured'
  desc 'Ensure password policy enforces minimum length.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.2.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.2.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe password_policy["#{parameter_xpath}/key[text()='minimumLength']/following-sibling::*[1][self::integer]"].map(&:to_i) do
    it { should_not be_empty }
    it { should all be >= password_min_length }
  end
end

control 'account-10' do
  impact 1.0
  title 'Ensure Complex Password Requirements Are Configured'
  desc 'Ensure password complexity rules (alphabetic, numeric, special characters, case) are enforced.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.2.3, 5.2.4, 5.2.5, 5.2.6', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.2.3, 5.2.4, 5.2.5, 5.2.6', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  %w(minimumLetters minimumNumericCharacters minimumSymbols minimumMixedCaseCharacters).each do |key|
    describe password_policy["#{parameter_xpath}/key[text()='#{key}']/following-sibling::*[1][self::integer]"].map(&:to_i) do
      it { should_not be_empty }
      it { should all be >= 1 }
    end
  end
end

control 'account-11' do
  impact 1.0
  title 'Ensure Password Age Is Configured'
  desc 'Ensure maximum password age expiration policy is configured.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.2.7', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.2.7', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  values = password_policy["#{parameter_xpath}/key[text()='policyAttributeExpiresEveryNDays']/following-sibling::*[1][self::integer]"].map(&:to_i) + password_policy["#{parameter_xpath}/key[text()='policyAttributeDaysUntilExpiration']/following-sibling::*[1][self::integer]"].map(&:to_i)
  describe values do
    it { should_not be_empty }
    it { should all be_between(1, 365) }
  end
end

control 'account-12' do
  impact 1.0
  title 'Ensure Password History Is Set to at least 24'
  desc 'Ensure password history depth prevents password reuse.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 5.2.8', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 5.2.8', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe password_policy["#{parameter_xpath}/key[text()='policyAttributePasswordHistoryDepth']/following-sibling::*[1][self::integer]"].map(&:to_i) do
    it { should_not be_empty }
    it { should all be >= 24 }
  end
end

control 'account-13' do
  impact 1.0
  title 'Ensure Local Admin MCX Bypass Is Disabled'
  desc 'Ensure Local Admin MCX Bypass Is Disabled.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 2.13.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 2.13.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe macos_preference('com.apple.loginwindow', 'AdminMayDisableMCX') do
    its('value') { should eq false }
  end
end
