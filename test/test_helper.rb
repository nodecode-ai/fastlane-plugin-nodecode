# frozen_string_literal: true

require "minitest/autorun"
require "json"
require "tmpdir"
require "socket"
require "open3"

# Load real fastlane if installed (e.g. CI with fastlane gem), otherwise register
# minimal compatible Fastlane/FastlaneCore shims so tests run anywhere.
begin
  require "fastlane"
rescue LoadError
  module FastlaneCore
    class Interface
      class FastlaneError < StandardError; end
    end

    class UI
      class << self
        attr_accessor :messages

        def reset!
          @messages = []
        end

        def message(text)
          (@messages ||= []) << [:message, text]
        end

        def success(text)
          (@messages ||= []) << [:success, text]
        end

        def user_error!(text)
          raise Interface::FastlaneError, text
        end
      end
    end

    class ConfigItem
      attr_reader :key, :env_name, :description, :optional, :default_value, :sensitive, :type

      def initialize(key:, env_name: nil, description: "", optional: false, default_value: nil, sensitive: false, type: String)
        @key = key
        @env_name = env_name
        @description = description
        @optional = optional
        @default_value = default_value
        @sensitive = sensitive
        @type = type
      end
    end
  end

  module Fastlane
    class Boolean; end
    UI = FastlaneCore::UI

    class Action
      def self.is_supported?(_platform)
        true
      end
    end

    module Actions
      module SharedValues; end

      def self.lane_context
        @lane_context ||= {}
      end
    end
  end

  # Satisfy require 'fastlane/action', 'fastlane_core/ui/ui', 'fastlane_core/configuration/config_item'
  %w[
    fastlane/action
    fastlane/boolean
    fastlane_core/ui/ui
    fastlane_core/configuration/config_item
  ].each do |feat|
    $LOADED_FEATURES << "#{feat}.rb" unless $LOADED_FEATURES.any? { |f| f.end_with?("#{feat}.rb") }
  end
end

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "fastlane/plugin/nodecode"
