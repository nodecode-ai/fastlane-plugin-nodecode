# frozen_string_literal: true

require "fastlane/action"
require "fastlane/boolean"
require "fastlane_core/configuration/config_item"
require_relative "../helper/nodecode_helper"

module Fastlane
  module Actions
    module SharedValues
      NODECODE_AUDIT_REPORT = :NODECODE_AUDIT_REPORT unless const_defined?(:NODECODE_AUDIT_REPORT)
      NODECODE_AUDIT_FINDINGS = :NODECODE_AUDIT_FINDINGS unless const_defined?(:NODECODE_AUDIT_FINDINGS)
      NODECODE_AUDIT_MAX_SEVERITY = :NODECODE_AUDIT_MAX_SEVERITY unless const_defined?(:NODECODE_AUDIT_MAX_SEVERITY)
    end

    class NodecodeCyberAuditAction < Action
      SYSTEM_PROMPT = <<~PROMPT.strip
        You are an application security auditor reviewing iOS, Android, macOS, and CI release changes.
        Identify concrete security vulnerabilities, leaked secrets, insecure ATS or cleartext transport,
        debuggable release flags, unsafe permissions, auth flaws, and supply-chain risks.
        Return strictly a JSON object with keys:
        - "summary": concise one-sentence summary
        - "findings": array of objects with keys "severity" ("critical"|"high"|"medium"|"low"|"info"),
          "category", "location", "title", "detail", and "remediation".
        Do not invent findings if the input is clean; return an empty findings array.
      PROMPT

      def self.run(params)
        sections = []
        static_findings = []

        if params[:include_git_diff]
          diff_text = Helper::NodecodeHelper.collect_git_diff(
            base_ref: params[:base_ref],
            head_ref: params[:head_ref],
            pathspecs: params[:pathspecs],
            max_bytes: params[:max_diff_bytes],
            chdir: params[:working_directory]
          )
          unless diff_text.strip.empty?
            sections << "### Git Diff (#{params[:base_ref]}..#{params[:head_ref]})\n#{diff_text}"
            static_findings.concat(Helper::NodecodeHelper.scan_mobile_patterns(diff_text, source_label: "git-diff"))
          end
        end

        Array(params[:files]).each do |path|
          file_ctx = Helper::NodecodeHelper.read_files_context([path], max_bytes: params[:max_diff_bytes])
          sections << file_ctx
          static_findings.concat(Helper::NodecodeHelper.scan_mobile_patterns(file_ctx, source_label: path))
        end

        if sections.empty?
          UI.message("nodecode_cyber_audit: no diff or target files to inspect.")
          result = {
            "summary" => "No diff or target files provided for audit.",
            "max_severity" => "none",
            "findings" => [],
            "raw_response" => ""
          }
        elsif params[:offline_only]
          result = Helper::NodecodeHelper.parse_audit_response("", static_findings: static_findings)
        else
          client = Helper::NodecodeHelper.build_client(
            api_key: params[:api_key],
            base_url: params[:base_url],
            read_timeout: params[:read_timeout],
            require_auth: true
          )

          user_prompt = <<~MSG
            Audit the following mobile app changes and configuration files before release.
            Return JSON only.

            #{sections.join("\n\n")}
          MSG

          response = client.chat_completion(
            model: params[:model],
            messages: [
              { "role" => "system", "content" => SYSTEM_PROMPT },
              { "role" => "user", "content" => user_prompt }
            ],
            temperature: 0.0,
            max_tokens: params[:max_tokens],
            reasoning_effort: params[:reasoning_effort]
          )
          raw_text = ::Nodecode.first_content(response).to_s
          result = Helper::NodecodeHelper.parse_audit_response(raw_text, static_findings: static_findings)
        end

        report_content = if params[:output_format].to_s.downcase == "json"
                           JSON.pretty_generate(result)
                         else
                           Helper::NodecodeHelper.format_markdown_report(result)
                         end

        Helper::NodecodeHelper.write_output_file(params[:output_path], report_content) if params[:output_path]

        Actions.lane_context[SharedValues::NODECODE_AUDIT_REPORT] = report_content
        Actions.lane_context[SharedValues::NODECODE_AUDIT_FINDINGS] = result["findings"]
        Actions.lane_context[SharedValues::NODECODE_AUDIT_MAX_SEVERITY] = result["max_severity"]

        UI.message("nodecode_cyber_audit: #{result['findings'].length} finding(s), max severity: #{result['max_severity']}")

        if Helper::NodecodeHelper.severity_meets_threshold?(result["max_severity"], params[:fail_on])
          UI.user_error!(
            "nodecode_cyber_audit failed gate (max_severity=#{result['max_severity']}, fail_on=#{params[:fail_on]}): #{result['summary']}"
          )
        end

        result
      end

      def self.description
        "Audit iOS and Android diffs, manifests, and secrets with Nodecode Cyber v1 (Zero Data Retention)"
      end

      def self.details
        "Runs deterministic mobile AppSec checks plus a memory-only Zero Data Retention review via Nodecode Cyber v1 before shipping builds to TestFlight, App Store, or Google Play."
      end

      def self.authors
        ["Foresight Labs"]
      end

      def self.category
        :testing
      end

      def self.return_type
        :hash
      end

      def self.return_value
        "Hash containing 'summary', 'max_severity', 'findings', and 'raw_response'."
      end

      def self.output
        [
          ["NODECODE_AUDIT_REPORT", "Formatted Markdown or JSON security audit report"],
          ["NODECODE_AUDIT_FINDINGS", "Array of structured security findings"],
          ["NODECODE_AUDIT_MAX_SEVERITY", "Highest finding severity (none, info, low, medium, high, critical)"]
        ]
      end

      def self.available_options
        [
          FastlaneCore::ConfigItem.new(
            key: :api_key,
            env_name: "NODECODE_API_KEY",
            description: "Nodecode API key (https://nodecode.ai/account/keys)",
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
            description: "Model ID to use for security audit",
            optional: true,
            default_value: ::Nodecode::MODEL_CYBER_V1,
            type: String
          ),
          FastlaneCore::ConfigItem.new(
            key: :include_git_diff,
            description: "Include git diff between base_ref and head_ref",
            optional: true,
            default_value: true,
            type: Boolean
          ),
          FastlaneCore::ConfigItem.new(
            key: :base_ref,
            description: "Git base ref for diff review",
            optional: true,
            default_value: "HEAD~1",
            type: String
          ),
          FastlaneCore::ConfigItem.new(
            key: :head_ref,
            description: "Git head ref for diff review",
            optional: true,
            default_value: "HEAD",
            type: String
          ),
          FastlaneCore::ConfigItem.new(
            key: :pathspecs,
            description: "Optional array of git pathspecs to scope the diff",
            optional: true,
            type: Array
          ),
          FastlaneCore::ConfigItem.new(
            key: :files,
            description: "Optional array of files (e.g. Info.plist, AndroidManifest.xml) to audit directly",
            optional: true,
            default_value: [],
            type: Array
          ),
          FastlaneCore::ConfigItem.new(
            key: :working_directory,
            description: "Git repository directory",
            optional: true,
            default_value: Dir.pwd,
            type: String
          ),
          FastlaneCore::ConfigItem.new(
            key: :max_diff_bytes,
            description: "Maximum bytes to send per diff or file",
            optional: true,
            default_value: 80_000,
            type: Integer
          ),
          FastlaneCore::ConfigItem.new(
            key: :max_tokens,
            description: "Maximum completion tokens",
            optional: true,
            default_value: 4096,
            type: Integer
          ),
          FastlaneCore::ConfigItem.new(
            key: :reasoning_effort,
            description: "Optional Cyber v1 reasoning effort (low, medium, high)",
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
            key: :offline_only,
            description: "Run only built-in deterministic mobile security checks without network API calls",
            optional: true,
            default_value: false,
            type: Boolean
          ),
          FastlaneCore::ConfigItem.new(
            key: :fail_on,
            description: "Fail the lane if max severity meets or exceeds this threshold (none, info, low, medium, high, critical)",
            optional: true,
            default_value: "none",
            type: String
          ),
          FastlaneCore::ConfigItem.new(
            key: :output_path,
            description: "Optional file path to write the audit report",
            optional: true,
            type: String
          ),
          FastlaneCore::ConfigItem.new(
            key: :output_format,
            description: "Report format written to output_path and NODECODE_AUDIT_REPORT (markdown or json)",
            optional: true,
            default_value: "markdown",
            type: String
          )
        ]
      end

      def self.example_code
        [
          'nodecode_cyber_audit(base_ref: "origin/main", files: ["ios/App/Info.plist", "android/app/src/main/AndroidManifest.xml"], fail_on: "high", output_path: "fastlane/nodecode-audit.md")'
        ]
      end

      def self.is_supported?(_platform)
        true
      end
    end
  end
end
