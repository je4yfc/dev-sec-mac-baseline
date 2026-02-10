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

title 'storage settings'

control 'storage-01' do
  impact 1.0
  title 'Ensure all user storage APFS volumes are encrypted'
  desc 'Ensure APFS volumes report encryption enabled.'

  ap_output = command('/usr/sbin/diskutil ap list').stdout

  only_if('No APFS containers found') do
    !ap_output.match?(/No APFS Containers found/i)
  end

  describe 'APFS encryption status' do
    it 'does not report unencrypted volumes' do
      expect(ap_output).not_to match(/Encrypted:\s+No/i)
      expect(ap_output).not_to match(/FileVault:\s+No/i)
    end
  end

  describe 'APFS encryption presence' do
    it 'reports encrypted volumes' do
      expect(ap_output).to match(/Encrypted:\s+Yes/i).or match(/FileVault:\s+Yes/i)
    end
  end
end

control 'storage-02' do
  impact 1.0
  title 'Ensure all user storage CoreStorage volumes are encrypted'
  desc 'Ensure all CoreStorage Logical Volume Family disks report fully secure encryption.'

  cs_output = command('/usr/sbin/diskutil cs list').stdout

  only_if('No CoreStorage logical volume groups found') do
    !cs_output.match?(/No CoreStorage logical volume groups found/i)
  end

  describe 'CoreStorage encryption status' do
    it 'is fully secure for each Logical Volume Family' do
      lvf_count = cs_output.scan(/Logical Volume Family/).size
      secure_count = cs_output.scan(/Fully Secure/i).size
      expect(lvf_count).to be > 0
      expect(secure_count).to be >= lvf_count
    end
  end
end
