# frozen_string_literal: true

require 'json'
require 'shellwords'

# diskutil supplies volume roles separately from physical device location.
class MacosVolumes < Inspec.resource(1)
  name 'macos_volumes'
  supports platform: 'darwin'

  def diskutil_json(arguments)
    arguments = arguments.sub(/\A(apfs list|list|info)/, '\1 -plist')
    result = inspec.command("/usr/sbin/diskutil #{arguments} | /usr/bin/plutil -convert json -o - -")
    raise Inspec::Exceptions::ResourceFailed, result.stderr unless result.exit_status.zero?

    JSON.parse(result.stdout)
  rescue JSON::ParserError => e
    raise Inspec::Exceptions::ResourceFailed, e.message
  end

  def user_storage_volumes(location)
    list = diskutil_json("list #{location}")
    apfs = diskutil_json('apfs list').fetch('Containers')
    roles = apfs.flat_map { |container| container.fetch('Volumes') }.to_h do |volume|
      [volume.fetch('DeviceIdentifier'), volume.fetch('Roles')]
    end
    volumes = list.fetch('AllDisksAndPartitions').flat_map do |disk|
      disk.fetch('APFSVolumes', []) + disk.fetch('Partitions', []).select { |p| p['Content'] == 'Apple_HFS' }
    end
    volumes = volumes.reject do |volume|
      (roles.fetch(volume.fetch('DeviceIdentifier'), []) & %w(Preboot Recovery VM Update xART Hardware)).any?
    end
    volumes = volumes.map do |volume|
      diskutil_json("info #{Shellwords.escape(volume.fetch('DeviceIdentifier'))}")
    end
    volumes.reject do |volume|
      volume.fetch('MountPoint', '').include?('/CoreSimulator/') || (location == 'external' && volume['WritableVolume'] == false)
    end
  end
end
