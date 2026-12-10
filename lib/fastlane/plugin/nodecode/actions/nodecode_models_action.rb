# frozen_string_literal: true

require "fastlane/action"
require "fastlane_core/configuration/config_item"
require_relative "../helper/nodecode_helper"

module Fastlane
  module Actions
    module SharedValues
      NODECODE_MODELS = :NODECODE_MODELS unless const_defined?(:NODECODE_MODELS)
    end

    class NodecodeModelsAction < Action
      def self.run(params)
        client = Helper::NodecodeHelper.build_client(
          api_key: nil,
          base_url: params[:base_url],
          read_timeout: params[:read_timeout],
          require_auth: false
        )

        payload = client.list_models
        models = payload.is_a?(Hash) ? Array(payload["data"]) : []
        Actions.lane_context[SharedValues::NODECODE_MODELS] = models

        ids = models.filter_map { |m| m.is_a?(Hash) ? m["id"] : nil }
        UI.message("nodecode_models: found #{models.length} model(s): #{ids.join(', ')}")
        models
      end

      def self.description
        "List available Nodecode API models, context windows, and pricing without authentication"
      end

      def self.details
        "Queries GET /v1/models on the Nodecode API and stores the model catalog in SharedValues::NODECODE_MODELS."
      end

      def self.authors
        ["Foresight Labs"]
      end

      def self.category
        :misc
      end

      def self.return_value
        "Array of model metadata hashes returned by /v1/models."
      end

      def self.output
        [
          ["NODECODE_MODELS", "Array of Nodecode model metadata hashes"]
        ]
      end

      def self.available_options
        [
          FastlaneCore::ConfigItem.new(
            key: :base_url,
            env_name: "NODECODE_BASE_URL",
            description: "Nodecode inference API base URL",
            optional: true,
            default_value: ::Nodecode::DEFAULT_BASE_URL,
            type: String
          ),
          FastlaneCore::ConfigItem.new(
            key: :read_timeout,
            description: "HTTP read timeout in seconds",
            optional: true,
            default_value: 30,
            type: Integer
          )
        ]
      end

      def self.example_code
        [
          "models = nodecode_models"
        ]
      end

      def self.is_supported?(_platform)
        true
      end
    end
  end
end
