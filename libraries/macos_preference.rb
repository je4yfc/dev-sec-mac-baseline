# frozen_string_literal: true

require 'json'
require 'shellwords'

# NSUserDefaults includes managed preferences and the target user's preference search list.
class MacosPreference < Inspec.resource(1)
  name 'macos_preference'
  supports platform: 'darwin'

  attr_reader :value

  def initialize(domain, key, username = 'root')
    super()
    script = "ObjC.import('Foundation'); " \
             "var v = ObjC.deepUnwrap($.NSUserDefaults.alloc.initWithSuiteName(#{domain.to_json}).objectForKey(#{key.to_json})); " \
             'JSON.stringify(v === undefined ? null : v)'
    result = inspec.command("/usr/bin/sudo -n -H -u #{Shellwords.escape(username)} /usr/bin/osascript -l JavaScript -e #{Shellwords.escape(script)}")
    raise Inspec::Exceptions::ResourceFailed, result.stderr unless result.exit_status.zero?

    @value = JSON.parse(result.stdout)
  rescue JSON::ParserError => e
    raise Inspec::Exceptions::ResourceFailed, "Cannot read #{domain}/#{key}: #{e.message}"
  end
end
