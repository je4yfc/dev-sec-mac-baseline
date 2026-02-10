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

title 'service settings'

control 'service-01' do
  impact 1.0
  title 'Ensure HTTP Server Is Disabled'
  desc 'Ensure the built-in Apache HTTP server is not running.'

  describe command('/bin/launchctl list | /usr/bin/grep -c "org.apache.httpd"') do
    its('stdout.strip') { should eq '0' }
  end
end

control 'service-02' do
  impact 1.0
  title 'Ensure NFS Server Is Disabled'
  desc 'Ensure the NFS fileserver service is disabled.'

  describe command('/sbin/nfsd status') do
    its('stdout') { should match(/nfsd service.*disabled/i) }
  end

  describe file('/etc/exports') do
    it { should_not exist }
  end
end
