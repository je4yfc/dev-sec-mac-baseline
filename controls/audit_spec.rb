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

control 'audit-01' do
  impact 1.0
  title 'Ensure Security Auditing Is Enabled'
  desc 'Ensure auditd system security auditing daemon is enabled and running.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 3.1'

  describe launchd_service('com.apple.auditd') do
    it { should be_running }
    it { should be_enabled }
  end
end

control 'audit-02' do
  impact 1.0
  title 'Ensure Security Auditing Flags For User-Attributable Events Are Configured Per Local Organizational Requirements'
  desc 'Ensure audit_control flags record required security events.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 3.2'

  describe file('/etc/security/audit_control') do
    it { should exist }
    its('content') { should match(/^flags:\s*.*(aa|ad|lo|-all)/) }
  end
end

control 'audit-03' do
  impact 1.0
  title 'Ensure install.log Is Retained for 365 or More Days and No Maximum Size'
  desc 'Ensure newsyslog configuration retains install.log for at least 365 days.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 3.3'

  describe file('/etc/newsyslog.conf') do
    its('content') { should match(%r{/var/log/install\.log\s+.*\s+365\b}) }
  end
end

control 'audit-04' do
  impact 1.0
  title 'Ensure Security Auditing Logs Are Retained for 30 Days'
  desc 'Ensure audit_control expire-after setting retains audit logs for at least 30 days.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 3.4'

  describe file('/etc/security/audit_control') do
    its('content') { should match(/^expire-after:\s*(30d|[1-9][0-9]+d)/) }
  end
end

control 'audit-05' do
  impact 1.0
  title 'Ensure Access to Audit Records Is Controlled'
  desc 'Ensure audit log directory /var/audit and control files have restricted permissions.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 3.5'

  describe file('/etc/security/audit_control') do
    it { should exist }
    it { should be_owned_by 'root' }
    it { should_not be_readable.by('other') }
    it { should_not be_writable.by('other') }
  end

  describe directory('/var/audit') do
    it { should exist }
    it { should be_owned_by 'root' }
    it { should_not be_readable.by('other') }
    it { should_not be_writable.by('other') }
  end
end

control 'audit-06' do
  impact 1.0
  title 'Audit Software Inventory'
  desc 'Review installed software packages and applications against organizational inventory standards.'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v1.0.0, recommendation 3.6'

  describe 'Software Inventory' do
    it('requires manual review') do
      skip 'Perform periodic software inventory audit against authorized application list.'
    end
  end
end
