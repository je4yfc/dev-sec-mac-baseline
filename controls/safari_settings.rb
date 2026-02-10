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

title 'safari settings'

safari_history_age_days = input('safari_history_age_days', value: 365)
safari_hide_ip_setting = input('safari_hide_ip_setting', value: 33422564)
safari_users = users.where { uid >= 501 }.usernames

control 'safari-01' do
  impact 1.0
  title 'Ensure Automatic Opening of Safe Files in Safari Is Disabled'
  desc 'Ensure Safari does not automatically open safe files.'

  describe command(%q(/usr/sbin/system_profiler SPConfigurationProfileDataType | /usr/bin/grep AutoOpenSafeDownloads | /usr/bin/tr -d ' ')) do
    its('stdout') { should match(/AutoOpenSafeDownloads=(0|false);?/i) }
  end
end

control 'safari-02' do
  impact 1.0
  title 'Audit History and Remove History Items'
  desc 'Ensure Safari history retention is set to the organization-required value via profile.'

  describe command(%q(/usr/sbin/system_profiler SPConfigurationProfileDataType | /usr/bin/grep HistoryAgeInDaysLimit | /usr/bin/tr -d ' ')) do
    its('stdout') { should match(/HistoryAgeInDaysLimit=#{Regexp.escape(safari_history_age_days.to_s)}/) }
  end
end

control 'safari-03' do
  impact 1.0
  title 'Ensure Warn When Visiting A Fraudulent Website in Safari Is Enabled'
  desc 'Ensure Safari warns when visiting fraudulent websites.'

  describe command(%q(/usr/sbin/system_profiler SPConfigurationProfileDataType | /usr/bin/grep WarnAboutFraudulentWebsites | /usr/bin/tr -d ' ')) do
    its('stdout') { should match(/WarnAboutFraudulentWebsites=(1|true);?/i) }
  end
end

control 'safari-04' do
  impact 1.0
  title 'Ensure Prevent Cross-site Tracking in Safari Is Enabled'
  desc 'Ensure Safari cross-site tracking prevention is enabled via profile.'

  describe command(%q(/usr/sbin/system_profiler SPConfigurationProfileDataType | /usr/bin/grep BlockStoragePolicy | /usr/bin/tr -d ' ')) do
    its('stdout') { should match(/BlockStoragePolicy=2;?/i) }
  end

  describe command(%q(/usr/sbin/system_profiler SPConfigurationProfileDataType | /usr/bin/grep WebKitPreferences.storageBlockingPolicy | /usr/bin/tr -d ' ')) do
    its('stdout') { should match(/WebKitPreferences\.storageBlockingPolicy=1;?/i) }
  end

  describe command(%q(/usr/sbin/system_profiler SPConfigurationProfileDataType | /usr/bin/grep WebKitStorageBlockingPolicy | /usr/bin/tr -d ' ')) do
    its('stdout') { should match(/WebKitStorageBlockingPolicy=1;?/i) }
  end
end

control 'safari-05' do
  impact 1.0
  title 'Audit Hide IP Address in Safari Setting'
  desc 'Ensure Safari hide IP address setting matches the organization-required value.'

  only_if('No local user accounts found to audit') { !safari_users.empty? }

  safari_users.each do |username|
    prefs = "/Users/#{username}/Library/Containers/com.apple.Safari/Data/Library/Preferences/com.apple.Safari"
    describe command(%Q(/usr/bin/sudo -u #{username} /usr/bin/defaults read #{prefs} WBSPrivacyProxyAvailabilityTraffic)) do
      its('stdout.strip') { should eq safari_hide_ip_setting.to_s }
    end
  end
end

control 'safari-06' do
  impact 1.0
  title 'Ensure Advertising Privacy Protection in Safari Is Enabled'
  desc 'Ensure Safari private click measurement is enabled via profile.'

  describe command(%q(/usr/sbin/system_profiler SPConfigurationProfileDataType | /usr/bin/grep "WebKitPreferences.privateClickMeasurementEnabled" | /usr/bin/tr -d ' ')) do
    its('stdout') { should match(/WebKitPreferences\.privateClickMeasurementEnabled=(1|true);?/i) }
  end
end

control 'safari-07' do
  impact 1.0
  title 'Ensure Show Full Website Address in Safari Is Enabled'
  desc 'Ensure Safari shows full website addresses via profile.'

  describe command(%q(/usr/sbin/system_profiler SPConfigurationProfileDataType | /usr/bin/grep ShowFullURLInSmartSearchField | /usr/bin/tr -d ' ')) do
    its('stdout') { should match(/ShowFullURLInSmartSearchField=(1|true);?/i) }
  end
end

control 'safari-08' do
  impact 1.0
  title 'Ensure Show Status Bar Is Enabled'
  desc 'Ensure Safari status bar is enabled via profile.'

  describe command(%q(/usr/sbin/system_profiler SPConfigurationProfileDataType | /usr/bin/grep ShowOverlayStatusBar | /usr/bin/tr -d ' ')) do
    its('stdout') { should match(/ShowOverlayStatusBar=(1|true);?/i) }
  end
end
