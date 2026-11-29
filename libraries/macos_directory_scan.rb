# frozen_string_literal: true

require 'shellwords'

# SIP-protected trees are not writable by ordinary processes, regardless of mode bits.
class MacosDirectoryScan < Inspec.resource(1)
  name 'macos_directory_scan'
  supports platform: 'darwin'

  attr_reader :paths, :errors

  def initialize(root, predicates)
    super()
    sip = inspec.command('/usr/bin/csrutil status')
    protected = sip.exit_status.zero? && sip.stdout.match?(/^System Integrity Protection status: enabled\./)
    prune = protected ? '-flags +restricted -prune -o ' : ''
    result = inspec.command("/usr/bin/find #{Shellwords.escape(root)} #{prune}-type d #{predicates} -print")
    @paths = result.stdout.lines.map(&:chomp)
    @errors = result.stderr.lines.reject do |line|
      protected && line.match?(%r{\Afind: /Library/Caches/com\.apple\.(?:amsengagementd\.classicdatavault|aneuserd|aned): Operation not permitted\s*\z})
    end
    @errors << "find exited #{result.exit_status} without diagnostics" if result.exit_status != 0 && result.stderr.empty?
  end
end
