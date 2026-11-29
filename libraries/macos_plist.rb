# frozen_string_literal: true

require 'rexml/document'
require 'shellwords'

# Convert on the target; binary property lists must not be parsed as plain text.
class MacosPlist < Inspec.resource(1)
  name 'macos_plist'
  supports platform: 'darwin'

  def initialize(path)
    super()
    @path = path
  end

  def params
    return {} unless inspec.file(@path).exist?

    result = inspec.command("/usr/bin/plutil -convert xml1 -o - #{Shellwords.escape(@path)}")
    raise Inspec::Exceptions::ResourceFailed, result.stderr unless result.exit_status.zero?

    decode(REXML::Document.new(result.stdout).root.elements[1])
  rescue REXML::ParseException => e
    raise Inspec::Exceptions::ResourceFailed, e.message
  end

  def decode(element)
    case element.name
    when 'dict'
      element.elements.to_a.each_slice(2).to_h { |key, value| [key.text, decode(value)] }
    when 'array'
      element.elements.map { |value| decode(value) }
    when 'true' then true
    when 'false' then false
    when 'integer' then Integer(element.text)
    when 'real' then Float(element.text)
    else element.text.to_s
    end
  end
end
