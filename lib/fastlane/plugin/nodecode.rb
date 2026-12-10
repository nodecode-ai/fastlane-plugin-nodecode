# frozen_string_literal: true

require "fastlane/plugin/nodecode/version"

module Fastlane
  module Nodecode
    # Return all .rb files inside the "helper" and "actions" directories.
    def self.all_classes
      helpers = Dir[File.expand_path("nodecode/helper/*.rb", __dir__)].sort
      actions = Dir[File.expand_path("nodecode/actions/*.rb", __dir__)].sort
      helpers + actions
    end
  end
end

Fastlane::Nodecode.all_classes.each do |current|
  require current
end
