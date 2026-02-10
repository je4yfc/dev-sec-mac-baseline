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

title 'account policies'

control 'account-01' do
  impact 1.0
  title 'Ensure Password Account Lockout Threshold Is Configured'
  desc 'Ensure the maximum failed authentication attempts is set to 5 or fewer.'

  describe command(%q(/usr/bin/pwpolicy -getaccountpolicies 2>/dev/null | /usr/bin/tail -n +2 | /usr/bin/xmllint --xpath '//dict/key[text()="policyAttributeMaximumFailedAuthentications"]/following-sibling::integer[1]/text()' -)) do
    its('stdout.strip') { should satisfy { |v| v.match?(/^\d+$/) && v.to_i <= 5 } }
  end
end

control 'account-02' do
  impact 1.0
  title 'Ensure Password Minimum Length Is Configured'
  desc 'Ensure minimum password length is at least 15 characters.'

  describe command(%q(/usr/bin/pwpolicy -getaccountpolicies | /usr/bin/grep -e "policyAttributePassword matches" | /usr/bin/grep -e "[0-9][0-9]" | /usr/bin/cut -b 46-53 | /usr/bin/cut -d',' -f1 | /usr/bin/cut -d'{' -f2)) do
    its('stdout.strip') { should satisfy { |v| v.match?(/^\d+$/) && v.to_i >= 15 } }
  end
end

control 'account-03' do
  impact 1.0
  title 'Ensure Complex Password Must Contain Alphabetic Characters Is Configured'
  desc 'Ensure passwords require at least one alphabetic character.'

  describe command(%q(/bin/bash -c 'pref1=$(/usr/bin/pwpolicy -getaccountpolicies | /usr/bin/grep -e "Contain at least one number and one alphabetic character." | /usr/bin/cut -b 13-68); pref2=$(/usr/bin/pwpolicy -getaccountpolicies | /usr/bin/grep -A1 minimumLetters | /usr/bin/tail -1 | /usr/bin/cut -d">" -f2 | /usr/bin/cut -d "<" -f1); if [ "$pref1" = "Contain at least one number and one alphabetic character" ]; then echo "true"; elif [[ "$pref2" != "" && "$pref2" -ge 1 ]]; then echo "true"; else echo "false"; fi')) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'account-04' do
  impact 1.0
  title 'Ensure Complex Password Must Contain Numeric Character Is Configured'
  desc 'Ensure passwords require at least one numeric character.'

  describe command(%q(/bin/bash -c 'pref1=$(/usr/bin/pwpolicy -getaccountpolicies | /usr/bin/grep -e "Contain at least one number and one alphabetic character." | /usr/bin/cut -b 13-68); pref2=$(/usr/bin/pwpolicy -getaccountpolicies | /usr/bin/grep -A1 minimumNumericCharacters | /usr/bin/tail -1 | /usr/bin/cut -d">" -f2 | /usr/bin/cut -d "<" -f1); if [ "$pref1" = "Contain at least one number and one alphabetic character" ]; then echo "true"; elif [[ "$pref2" != "" && "$pref2" -ge 1 ]]; then echo "true"; else echo "false"; fi')) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'account-05' do
  impact 1.0
  title 'Ensure Complex Password Must Contain Special Character Is Configured'
  desc 'Ensure passwords require at least one special character.'

  describe command(%q(/bin/bash -c 'pref1=$(/usr/bin/pwpolicy -getaccountpolicies | /usr/bin/grep -e "policyAttributePassword matches '(.*[^a-zA-Z0-9].*){1,}'" | /usr/bin/cut -b 12-67); pref2=$(/usr/bin/pwpolicy -getaccountpolicies | /usr/bin/grep -A1 minimumSymbols | /usr/bin/tail -1 | /usr/bin/cut -d">" -f2 | /usr/bin/cut -d "<" -f1); if [ "$pref1" = "policyAttributePassword matches '(.*[^a-zA-Z0-9].*){1,}'" ]; then echo "true"; elif [[ "$pref2" != "" && "$pref2" -ge 1 ]]; then echo "true"; else echo "false"; fi')) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'account-06' do
  impact 1.0
  title 'Ensure Complex Password Must Contain Uppercase and Lowercase Characters Is Configured'
  desc 'Ensure passwords require at least one mixed-case character.'

  describe command(%q(/bin/bash -c 'pref=$(/usr/bin/pwpolicy -getaccountpolicies | /usr/bin/grep -A1 minimumMixedCaseCharacters | /usr/bin/tail -1 | /usr/bin/cut -d">" -f2 | /usr/bin/cut -d "<" -f1); if [[ "$pref" != "" && "$pref" -ge 1 ]]; then echo "true"; else echo "false"; fi')) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'account-07' do
  impact 1.0
  title 'Ensure Password Age Is Configured'
  desc 'Ensure passwords expire after at most 365 days.'

  describe command(%q(/bin/bash -c 'pref1=$(/usr/bin/pwpolicy -getaccountpolicies | /usr/bin/grep -A1 policyAttributeExpiresEveryNDays | /usr/bin/tail -1 | /usr/bin/cut -d">" -f2 | /usr/bin/cut -d "<" -f1); pref2=$(/usr/bin/pwpolicy -getaccountpolicies | /usr/bin/grep -A1 policyAttributeDaysUntilExpiration | /usr/bin/tail -1 | /usr/bin/cut -d">" -f2 | /usr/bin/cut -d "<" -f1); if [[ "$pref1" != "" && "$pref1" -le 365 ]]; then echo "true"; elif [[ "$pref2" != "" && "$pref2" -le 365 ]]; then echo "true"; else echo "false"; fi')) do
    its('stdout.strip') { should eq 'true' }
  end
end

control 'account-08' do
  impact 1.0
  title 'Ensure Password History Is Set to at least 24'
  desc 'Ensure password history depth is at least 24.'

  describe command(%q(/bin/bash -c 'pref=$(/usr/bin/pwpolicy -getaccountpolicies | /usr/bin/grep -A1 policyAttributePasswordHistoryDepth | /usr/bin/tail -1 | /usr/bin/cut -d">" -f2 | /usr/bin/cut -d "<" -f1); if [[ "$pref" != "" && "$pref" -ge 24 ]]; then echo "true"; else echo "false"; fi')) do
    its('stdout.strip') { should eq 'true' }
  end
end
