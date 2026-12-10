# frozen_string_literal: true

require "fastlane/action"
require "fastlane_core/configuration/config_item"
require_relative "../helper/nodecode_helper"

module Fastlane
  module Actions
    module SharedValues
      NODECODE_PROMPT_RESPONSE = :NODECODE_PROMPT_RESPONSE unless const_defined?(:NODECODE_PROMPT_RESPONSE)
    end

    class NodecodePromptAction < Action
      def self.run(params)
        prompt_text = params[:prompt].to_s.strip
        UI.user_error!("nodecode_prompt requires a non-empty :prompt") if prompt_text.empty?

        if params[:input_files] && !params[:input_files].empty?
          file_context = Helper::NodecodeHelper.read_files_context(
            params[:input_files],
            max_bytes: params[:max_input_bytes]
          )
          prompt_text = "#{prompt_text}\n\n#{file_context}"
        end

        messages = []
        unless params[:system_prompt].to_s.strip.empty?
          messages << { "role" => "system", "content" => params[:system_prompt].to_s.strip }
        end
        messages << { "role" => "user", "content" => prompt_text }

        client = Helper::NodecodeHelper.build_client(
          api_key: params[:api_key],
          base_url: params[:base_url],
          read_timeout: params[:read_timeout],
          require_auth: true
        )

        response = client.chat_completion(
          model: params[:model],
          messages: messages,
          temperature: params[:temperature],
          max_tokens: params[:max_tokens],
          reasoning_effort: params[:reasoning_effort]
        )

        content = ::Nodecode.first_content(response).to_s.strip
        Helper::NodecodeHelper.write_output_file(params[:output_path], "#{content}\n") if params[:output_path]

        Actions.lane_context[SharedValues::NODECODE_PROMPT_RESPONSE] = content
        content
      end

      def self.description
        "Send a Zero Data Retention prompt to Nodecode Cyber v1 or Decide v1 from any Fastlane lane"
      end

      def self.details
        "Runs an authenticated completion against the Nodecode inference API with optional file context and stores the response in SharedValues::NODECODE_PROMPT_RESPONSE."
      end

      def self.authors
        ["Foresight Labs"]
      end

      def self.category
        :misc
      end

      def self.return_type
        :string
      end

      def self.return_value
        "Assistant response text from the Nodecode API."
      end

      def self.output
        [
          ["NODECODE_PROMPT_RESPONSE", "Assistant response text returned by Nodecode"]
        ]
      end

      def self.available_options
        [
          FastlaneCore::ConfigItem.new(
            key: :prompt,
            description: "User prompt to send to Nodecode",
            optional: false,
            type: String
          ),
          FastlaneCore::ConfigItem.new(
            key: :system_prompt,
            description: "Optional system prompt",
            optional: true,
            type: String
          ),
          FastlaneCore::ConfigItem.new(
            key: :input_files,
            description: "Optional array of file paths to append as context",
            optional: true,
            default_value: [],
            type: Array
          ),
          FastlaneCore::ConfigItem.new(
            key: :max_input_bytes,
            description: "Maximum combined bytes read from input_files",
            optional: true,
            default_value: 60_000,
            type: Integer
          ),
          FastlaneCore::ConfigItem.new(
            key: :api_key,
            env_name: "NODECODE_API_KEY",
            description: "Nodecode API key",
            optional: true,
            sensitive: true,
            type: String
          ),
          FastlaneCore::ConfigItem.new(
            key: :base_url,
            env_name: "NODECODE_BASE_URL",
            description: "Nodecode inference API base URL",
            optional: true,
            default_value: ::Nodecode::DEFAULT_BASE_URL,
            type: String
          ),
          FastlaneCore::ConfigItem.new(
            key: :model,
            env_name: "NODECODE_MODEL",
            description: "Model ID (defaults to nodecode-cyber-v1)",
            optional: true,
            default_value: ::Nodecode::MODEL_CYBER_V1,
            type: String
          ),
          FastlaneCore::ConfigItem.new(
            key: :temperature,
            description: "Sampling temperature",
            optional: true,
            type: Float
          ),
          FastlaneCore::ConfigItem.new(
            key: :max_tokens,
            description: "Maximum completion tokens",
            optional: true,
            default_value: 2048,
            type: Integer
          ),
          FastlaneCore::ConfigItem.new(
            key: :reasoning_effort,
            description: "Optional reasoning effort level",
            optional: true,
            type: String
          ),
          FastlaneCore::ConfigItem.new(
            key: :read_timeout,
            description: "HTTP read timeout in seconds",
            optional: true,
            default_value: 180,
            type: Integer
          ),
          FastlaneCore::ConfigItem.new(
            key: :output_path,
            description: "Optional file path to write the response",
            optional: true,
            type: String
          )
        ]
      end

      def self.example_code
        [
          'nodecode_prompt(prompt: "Check PrivacyInfo.xcprivacy for missing required reason APIs.", input_files: ["ios/PrivacyInfo.xcprivacy"])'
        ]
      end

      def self.is_supported?(_platform)
        true
      end
    end
  end
end
