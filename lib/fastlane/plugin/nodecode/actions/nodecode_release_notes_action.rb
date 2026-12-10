# frozen_string_literal: true

require "fastlane/action"
require "fastlane/boolean"
require "fastlane_core/configuration/config_item"
require_relative "../helper/nodecode_helper"

module Fastlane
  module Actions
    module SharedValues
      NODECODE_RELEASE_NOTES = :NODECODE_RELEASE_NOTES unless const_defined?(:NODECODE_RELEASE_NOTES)
      FL_CHANGELOG = :FL_CHANGELOG unless const_defined?(:FL_CHANGELOG)
    end

    class NodecodeReleaseNotesAction < Action
      def self.run(params)
        commits = params[:commits].to_s.strip
        if commits.empty?
          commits = Helper::NodecodeHelper.collect_git_log(
            from_ref: params[:from_ref],
            to_ref: params[:to_ref],
            max_commits: params[:max_commits],
            chdir: params[:working_directory]
          )
        end

        if commits.empty?
          UI.user_error!("nodecode_release_notes: no commits found for range.")
        end

        client = Helper::NodecodeHelper.build_client(
          api_key: params[:api_key],
          base_url: params[:base_url],
          read_timeout: params[:read_timeout],
          require_auth: true
        )

        system_prompt = <<~PROMPT.strip
          Write concise, user-facing mobile app release notes in #{params[:language]}.
          Group only meaningful user-visible improvements and fixes. Omit internal refactors, CI noise, and commit hashes.
          Keep the output plain text under #{params[:max_chars]} characters and never use em dashes.
        PROMPT

        response = client.chat_completion(
          model: params[:model],
          messages: [
            { "role" => "system", "content" => system_prompt },
            { "role" => "user", "content" => "Commits:\n#{commits}" }
          ],
          temperature: 0.2,
          max_tokens: params[:max_tokens]
        )

        notes = ::Nodecode.first_content(response).to_s.strip
        if params[:max_chars].to_i > 0 && notes.length > params[:max_chars].to_i
          notes = notes[0, params[:max_chars].to_i].rstrip
        end

        Helper::NodecodeHelper.write_output_file(params[:output_path], "#{notes}\n") if params[:output_path]

        Actions.lane_context[SharedValues::NODECODE_RELEASE_NOTES] = notes
        Actions.lane_context[SharedValues::FL_CHANGELOG] = notes if params[:set_fl_changelog]

        UI.success("nodecode_release_notes: generated #{notes.length} character(s) of release notes.")
        notes
      end

      def self.description
        "Generate App Store, TestFlight, or Google Play release notes from git commits via Nodecode ZDR API"
      end

      def self.details
        "Summarizes git commits into concise release notes using Nodecode's memory-only Zero Data Retention API and publishes them to SharedValues::NODECODE_RELEASE_NOTES and FL_CHANGELOG."
      end

      def self.authors
        ["Foresight Labs"]
      end

      def self.category
        :beta
      end

      def self.return_type
        :string
      end

      def self.return_value
        "Generated release notes string."
      end

      def self.output
        [
          ["NODECODE_RELEASE_NOTES", "Generated release notes text"],
          ["FL_CHANGELOG", "Populated with generated release notes when set_fl_changelog is true"]
        ]
      end

      def self.available_options
        [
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
            description: "Model ID to generate release notes",
            optional: true,
            default_value: ::Nodecode::MODEL_CYBER_V1,
            type: String
          ),
          FastlaneCore::ConfigItem.new(
            key: :from_ref,
            description: "Starting git ref or tag (defaults to previous tag)",
            optional: true,
            type: String
          ),
          FastlaneCore::ConfigItem.new(
            key: :to_ref,
            description: "Ending git ref",
            optional: true,
            default_value: "HEAD",
            type: String
          ),
          FastlaneCore::ConfigItem.new(
            key: :commits,
            description: "Explicit commit log text (skips running git log when supplied)",
            optional: true,
            type: String
          ),
          FastlaneCore::ConfigItem.new(
            key: :max_commits,
            description: "Maximum commits to read from git log",
            optional: true,
            default_value: 50,
            type: Integer
          ),
          FastlaneCore::ConfigItem.new(
            key: :working_directory,
            description: "Git repository directory",
            optional: true,
            default_value: Dir.pwd,
            type: String
          ),
          FastlaneCore::ConfigItem.new(
            key: :language,
            description: "Output language for release notes",
            optional: true,
            default_value: "English",
            type: String
          ),
          FastlaneCore::ConfigItem.new(
            key: :max_chars,
            description: "Maximum output character count (e.g. 500 for Google Play, 4000 for TestFlight)",
            optional: true,
            default_value: 500,
            type: Integer
          ),
          FastlaneCore::ConfigItem.new(
            key: :max_tokens,
            description: "Maximum completion tokens",
            optional: true,
            default_value: 1024,
            type: Integer
          ),
          FastlaneCore::ConfigItem.new(
            key: :read_timeout,
            description: "HTTP read timeout in seconds",
            optional: true,
            default_value: 120,
            type: Integer
          ),
          FastlaneCore::ConfigItem.new(
            key: :set_fl_changelog,
            description: "Also set SharedValues::FL_CHANGELOG for downstream pilot/deliver actions",
            optional: true,
            default_value: true,
            type: Boolean
          ),
          FastlaneCore::ConfigItem.new(
            key: :output_path,
            description: "Optional file path to write the generated release notes",
            optional: true,
            type: String
          )
        ]
      end

      def self.example_code
        [
          'notes = nodecode_release_notes(max_chars: 500, output_path: "fastlane/metadata/en-US/release_notes.txt")'
        ]
      end

      def self.is_supported?(_platform)
        true
      end
    end
  end
end
