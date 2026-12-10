# frozen_string_literal: true

require "fileutils"
require "json"
require "open3"
require "uri"
require "nodecode"
require "fastlane_core/ui/ui"
require_relative "../version"

module Fastlane
  UI = FastlaneCore::UI unless Fastlane.const_defined?(:UI)

  module Helper
    class NodecodeHelper
      SEVERITY_ORDER = %w[none info low medium high critical].freeze
      LOOPBACK_HOSTS = %w[127.0.0.1 localhost ::1].freeze

      STATIC_RULES = [
        {
          id: "ios-ats-arbitrary-loads",
          severity: "high",
          category: "transport-security",
          title: "iOS App Transport Security disabled (NSAllowsArbitraryLoads)",
          pattern: /<key>\s*NSAllowsArbitraryLoads\s*<\/key>\s*<true\s*\/>/mi,
          detail: "NSAllowsArbitraryLoads is set to true, permitting plaintext HTTP connections.",
          remediation: "Remove NSAllowsArbitraryLoads or scope NSExceptionDomains to exact endpoints."
        },
        {
          id: "android-cleartext-traffic",
          severity: "high",
          category: "transport-security",
          title: "Android cleartext traffic enabled",
          pattern: /android:usesCleartextTraffic\s*=\s*["']true["']/i,
          detail: "android:usesCleartextTraffic is true in manifest or config.",
          remediation: "Set android:usesCleartextTraffic=\"false\" and use HTTPS endpoints."
        },
        {
          id: "android-debuggable",
          severity: "critical",
          category: "build-hardening",
          title: "Android application marked debuggable",
          pattern: /android:debuggable\s*=\s*["']true["']/i,
          detail: "android:debuggable is true, allowing runtime inspection and code injection.",
          remediation: "Remove android:debuggable=\"true\" from release manifests."
        },
        {
          id: "android-allow-backup",
          severity: "medium",
          category: "data-storage",
          title: "Android allowBackup enabled",
          pattern: /android:allowBackup\s*=\s*["']true["']/i,
          detail: "android:allowBackup=\"true\" permits ADB or cloud backup extraction of app data.",
          remediation: "Set android:allowBackup=\"false\" or define explicit dataExtractionRules."
        },
        {
          id: "hardcoded-private-key",
          severity: "critical",
          category: "secrets",
          title: "Hardcoded PEM private key detected",
          pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/,
          detail: "A private key block appears directly in scanned source or diff.",
          remediation: "Rotate the key immediately and inject signing material via CI secrets or fastlane match."
        },
        {
          id: "hardcoded-api-credential",
          severity: "critical",
          category: "secrets",
          title: "Hardcoded API key or cloud credential detected",
          pattern: /(?:AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]{16,}|nc_live_[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35})/,
          detail: "A high-confidence cloud, payment, GitHub, or inference API key matches in scanned text.",
          remediation: "Revoke the credential immediately and load it from environment variables at runtime."
        }
      ].freeze

      def self.validate_base_url!(url)
        str = url.to_s.strip
        uri = URI.parse(str)
        unless uri.is_a?(URI::HTTP) && uri.host && !uri.host.empty?
          UI.user_error!("Invalid Nodecode base_url: #{str.inspect}")
        end

        host = uri.host.downcase.delete_prefix("[").delete_suffix("]")
        if uri.scheme != "https" && !LOOPBACK_HOSTS.include?(host)
          UI.user_error!("Nodecode base_url must use https:// (got #{str.inspect})")
        end

        str.sub(%r{/\z}, "")
      rescue URI::InvalidURIError => e
        UI.user_error!("Invalid Nodecode base_url: #{e.message}")
      end

      def self.build_client(api_key: nil, base_url: nil, read_timeout: 180, require_auth: true)
        resolved_url = validate_base_url!(base_url.to_s.empty? ? ::Nodecode::DEFAULT_BASE_URL : base_url)
        resolved_key = api_key.to_s.strip
        resolved_key = ENV["NODECODE_API_KEY"].to_s.strip if resolved_key.empty?

        if require_auth && resolved_key.empty?
          UI.user_error!("Missing Nodecode API key. Pass api_key or set NODECODE_API_KEY.")
        end

        ::Nodecode::Client.new(
          api_key: resolved_key.empty? ? nil : resolved_key,
          base_url: resolved_url,
          read_timeout: read_timeout.to_i,
          user_agent: "fastlane-plugin-nodecode/#{Fastlane::Nodecode::VERSION}"
        )
      end

      def self.collect_git_diff(base_ref:, head_ref: "HEAD", pathspecs: nil, max_bytes: 80_000, chdir: Dir.pwd)
        cmd = ["git", "diff", "--no-color", "--unified=3"]
        if base_ref && !base_ref.to_s.strip.empty?
          cmd << "#{base_ref}..#{head_ref}"
        else
          cmd << head_ref
        end

        specs = Array(pathspecs).map(&:to_s).reject(&:empty?)
        unless specs.empty?
          cmd << "--"
          cmd.concat(specs)
        end

        stdout, stderr, status = Open3.capture3(*cmd, chdir: chdir)
        unless status.success?
          UI.user_error!("git diff failed (#{status.exitstatus}): #{stderr.strip}")
        end

        truncate_utf8(stdout, max_bytes.to_i)
      end

      def self.collect_git_log(from_ref: nil, to_ref: "HEAD", max_commits: 50, chdir: Dir.pwd)
        resolved_from = from_ref.to_s.strip
        if resolved_from.empty?
          tag_out, _tag_err, tag_status = Open3.capture3(
            "git", "describe", "--tags", "--abbrev=0", "#{to_ref}^",
            chdir: chdir
          )
          resolved_from = tag_out.strip if tag_status.success?
        end

        range = resolved_from.empty? ? to_ref.to_s : "#{resolved_from}..#{to_ref}"
        cmd = [
          "git", "log",
          "--no-merges",
          "-n", max_commits.to_i.to_s,
          "--pretty=format:- %h %s",
          range
        ]
        stdout, stderr, status = Open3.capture3(*cmd, chdir: chdir)
        unless status.success?
          UI.user_error!("git log failed (#{status.exitstatus}): #{stderr.strip}")
        end

        stdout.strip
      end

      def self.read_files_context(paths, max_bytes: 60_000)
        parts = []
        remaining = max_bytes.to_i
        Array(paths).each do |raw_path|
          path = raw_path.to_s.strip
          next if path.empty?
          UI.user_error!("Input file not found: #{path}") unless File.file?(path)

          content = File.read(path, encoding: "UTF-8", invalid: :replace, undef: :replace)
          block = "### File: #{path}\n#{content}\n"
          if block.bytesize > remaining
            parts << truncate_utf8(block, remaining)
            break
          end

          parts << block
          remaining -= block.bytesize
          break if remaining <= 0
        end
        parts.join("\n")
      end

      def self.scan_mobile_patterns(text, source_label: "diff")
        return [] if text.to_s.empty?

        findings = []
        STATIC_RULES.each do |rule|
          next unless text.match?(rule[:pattern])

          findings << {
            "severity" => rule[:severity],
            "category" => rule[:category],
            "location" => source_label,
            "title" => rule[:title],
            "detail" => rule[:detail],
            "remediation" => rule[:remediation],
            "source" => "static"
          }
        end
        findings
      end

      def self.parse_audit_response(raw_text, static_findings: [])
        parsed = extract_json_object(raw_text)
        ai_findings = []
        summary = nil

        if parsed.is_a?(Hash)
          summary = parsed["summary"].to_s.strip
          raw_list = parsed["findings"]
          if raw_list.is_a?(Array)
            ai_findings = raw_list.filter_map { |item| normalize_finding(item) }
          end
        end

        merged = dedupe_findings(static_findings + ai_findings)
        max_sev = compute_max_severity(merged)
        if summary.nil? || summary.empty?
          summary = if merged.empty?
                      "No security findings reported."
                    else
                      "Identified #{merged.length} security finding(s); highest severity: #{max_sev}."
                    end
        end

        {
          "summary" => summary,
          "max_severity" => max_sev,
          "findings" => merged,
          "raw_response" => raw_text.to_s
        }
      end

      def self.severity_rank(severity)
        idx = SEVERITY_ORDER.index(severity.to_s.downcase.strip)
        idx.nil? ? 0 : idx
      end

      def self.compute_max_severity(findings)
        best = "none"
        Array(findings).each do |f|
          sev = f["severity"].to_s.downcase.strip
          best = sev if severity_rank(sev) > severity_rank(best)
        end
        best
      end

      def self.severity_meets_threshold?(actual, threshold)
        return false if threshold.nil? || threshold.to_s.strip.empty? || threshold.to_s.downcase == "none"

        severity_rank(actual) >= severity_rank(threshold)
      end

      def self.format_markdown_report(result)
        lines = [
          "# Nodecode Cyber v1 Security Audit",
          "",
          "- Highest severity: `#{result['max_severity']}`",
          "- Total findings: #{result['findings'].length}",
          "- Summary: #{result['summary']}",
          ""
        ]

        if result["findings"].empty?
          lines << "No issues detected."
        else
          lines << "## Findings"
          lines << ""
          result["findings"].each_with_index do |finding, idx|
            lines << "#{idx + 1}. **[#{finding['severity'].upcase}] #{finding['title']}** (`#{finding['location']}`)"
            lines << "   - Category: `#{finding['category']}`"
            lines << "   - Detail: #{finding['detail']}" unless finding["detail"].to_s.empty?
            lines << "   - Remediation: #{finding['remediation']}" unless finding["remediation"].to_s.empty?
          end
        end

        "#{lines.join("\n")}\n"
      end

      def self.write_output_file(path, content)
        return nil if path.to_s.strip.empty?

        FileUtils.mkdir_p(File.dirname(path))
        File.write(path, content, encoding: "UTF-8")
        path
      end

      def self.truncate_utf8(str, max_bytes)
        return "" if max_bytes <= 0
        return str if str.bytesize <= max_bytes

        sliced = str.byteslice(0, max_bytes)
        sliced = sliced.scrub("") unless sliced.valid_encoding?
        "#{sliced}\n... [truncated at #{max_bytes} bytes]"
      end

      def self.extract_json_object(raw_text)
        text = raw_text.to_s.strip
        return nil if text.empty?

        if (m = text.match(/```(?:json)?\s*(\{.*?\})\s*```/m))
          return parse_json_safe(m[1])
        end

        first = text.index("{")
        last = text.rindex("}")
        return nil unless first && last && last > first

        parse_json_safe(text[first..last])
      end

      def self.parse_json_safe(str)
        JSON.parse(str)
      rescue JSON::ParserError
        nil
      end

      def self.normalize_finding(item)
        return nil unless item.is_a?(Hash)

        sev = item["severity"].to_s.downcase.strip
        sev = "info" unless SEVERITY_ORDER.include?(sev) && sev != "none"

        title = item["title"].to_s.strip
        return nil if title.empty?

        {
          "severity" => sev,
          "category" => item["category"].to_s.strip.empty? ? "security" : item["category"].to_s.strip,
          "location" => item["location"].to_s.strip.empty? ? "diff" : item["location"].to_s.strip,
          "title" => title,
          "detail" => item["detail"].to_s.strip,
          "remediation" => item["remediation"].to_s.strip,
          "source" => item["source"].to_s.strip.empty? ? "cyber-v1" : item["source"].to_s.strip
        }
      end

      def self.dedupe_findings(list)
        seen = {}
        list.each_with_object([]) do |item, out|
          key = [item["severity"], item["title"].downcase, item["location"].downcase]
          next if seen[key]

          seen[key] = true
          out << item
        end
      end
    end
  end
end
