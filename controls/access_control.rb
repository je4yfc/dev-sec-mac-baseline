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

title 'access control'

control 'access-01' do
  impact 1.0
  title 'Ensure Home Folders Are Secure'
  desc 'Ensure user home directories are not group/world accessible beyond secure permissions.'

  describe command(%q(/usr/bin/find /System/Volumes/Data/Users -mindepth 1 -maxdepth 1 -type d -not -perm 700 -not -perm 710 -not -perm 711 | /usr/bin/grep -v "Shared" | /usr/bin/grep -v "Guest")) do
    its('stdout.strip') { should eq '' }
  end
end

control 'access-02' do
  impact 1.0
  title 'Ensure Appropriate Permissions Are Enabled for System Wide Applications'
  desc 'Ensure applications in /System/Volumes/Data/Applications are not world-writable.'

  describe command(%q(/usr/bin/find /System/Volumes/Data/Applications -iname "*.app" -type d -perm -2 -ls | /usr/bin/grep -v Xcode.app | /usr/bin/wc -l | /usr/bin/xargs)) do
    its('stdout.strip') { should eq '0' }
  end
end

control 'access-03' do
  impact 1.0
  title 'Ensure No World Writable Folders Exist in the System Folder'
  desc 'Ensure directories under /System/Volumes/Data/System are not world-writable.'

  describe command(%q(/usr/bin/find /System/Volumes/Data/System -type d -perm -2 -ls | /usr/bin/grep -vE "downloadDir|locks" | /usr/bin/wc -l | /usr/bin/xargs)) do
    its('stdout.strip') { should eq '0' }
  end
end

control 'access-04' do
  impact 1.0
  title 'Ensure No World Writable Folders Exist in the Library Folder'
  desc 'Ensure directories under /Library are not world-writable.'

  describe command(%q(/usr/bin/find /Library -type d -perm -002 ! -perm -1000 ! -xattrname com.apple.rootless 2>/dev/null | /usr/bin/wc -l | /usr/bin/xargs)) do
    its('stdout.strip') { should eq '0' }
  end
end
