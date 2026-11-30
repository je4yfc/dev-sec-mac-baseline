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

control 'audit-01' do
  impact 1.0
  title 'Ensure Security Auditing Is Enabled'
  desc 'Ensure auditd system security auditing daemon is enabled and running.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 3.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 3.1', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe launchd_service('com.apple.auditd') do
    it { should be_running }
    it { should be_enabled }
  end
  describe command('/usr/sbin/audit -c') do
    its('exit_status') { should eq 0 }
    its('stdout') { should match(/\bAUC_AUDITING\b/) }
  end
end

control 'audit-02' do
  impact 1.0
  title 'Ensure Security Auditing Flags For User-Attributable Events Are Configured Per Local Organizational Requirements'
  desc 'Ensure audit_control flags record required security events.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 3.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 3.2', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  flags = file('/etc/security/audit_control').content.to_s[/^flags:\s*(.*)$/, 1].to_s.split(',').map(&:strip)
  successful = %w(aa ad lo).all? { |flag| flags.include?(flag) }
  failed = flags.include?('-all') || %w(-ex -fm -fr -fw).all? { |flag| flags.include?(flag) }
  describe 'Required audit classes' do
    subject { flags.include?('all') || (successful && failed) }
    it { should eq true }
  end
end

control 'audit-03' do
  impact 1.0
  title 'Ensure install.log Is Retained for 365 or More Days and No Maximum Size'
  desc 'Ensure the install.log ASL configuration retains logs for at least 365 days without a total size cap.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 3.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 3.3', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  config = file('/etc/asl/com.apple.install')
  rules = config.content.to_s.lines.reject { |line| line.strip.start_with?('#') }.join
  ttls = rules.scan(/\bttl=(\d+)\b/i).flatten.map(&:to_i)
  describe ttls do
    it { should_not be_empty }
    it { should all be >= 365 }
  end
  describe rules do
    it { should_not match(/\ball_max\s*=/i) }
  end
end

control 'audit-04' do
  impact 1.0
  title 'Ensure Security Auditing Logs Are Retained for 30 Days'
  desc 'Ensure audit_control expire-after setting retains audit logs for at least 30 days.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 3.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 3.4', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  retention = file('/etc/security/audit_control').content.to_s[/^expire-after:\s*(.*)$/, 1].to_s
  days = retention[/\b(\d+)d\b/, 1]&.to_i
  describe days do
    it { should_not be_nil }
    it { should be >= 30 }
  end
  describe retention do
    it { should_not match(/\bOR\b/i) }
  end
end

control 'audit-05' do
  impact 1.0
  title 'Ensure Access to Audit Records Is Controlled'
  desc 'Ensure audit log directory /var/audit and control files have restricted permissions.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 3.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 3.5', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '1'

  describe file('/etc/security/audit_control') do
    it { should exist }
    its('owner') { should eq 'root' }
    its('group') { should eq 'wheel' }
    its('mode') { should cmp '0440' }
  end
  audit_dir = file('/etc/security/audit_control').content.to_s[/^dir:\s*(.+)$/, 1]
  describe audit_dir do
    it { should_not be_nil }
  end
  unless audit_dir.nil?
    describe directory(audit_dir) do
      it { should exist }
      its('owner') { should eq 'root' }
      its('group') { should eq 'wheel' }
      it { should_not be_readable.by('other') }
      it { should_not be_writable.by('group') }
      it { should_not be_writable.by('other') }
    end
    describe command("/usr/bin/find #{Shellwords.escape(audit_dir)} -type f ! -name current '(' ! -user root -o ! -group wheel -o ! -perm 0440 ')' -print") do
      its('exit_status') { should eq 0 }
      its('stdout.strip') { should be_empty }
    end
  end
end

control 'audit-06' do
  impact 1.0
  title 'Audit Software Inventory'
  desc 'Review installed software packages and applications against organizational inventory standards.'
  ref 'CIS Apple macOS 27 Golden Gate Benchmark v1.0.0, recommendations 3.6', url: 'https://www.cisecurity.org/benchmark/apple_os'
  ref 'CIS Apple macOS 26 Tahoe Benchmark v2.0.0, recommendations 3.6', url: 'https://www.cisecurity.org/benchmark/apple_os'
  tag 'level': '2'

  describe 'Software Inventory' do
    it('requires manual review') do
      skip 'Perform periodic software inventory audit against authorized application list.'
    end
  end
end
