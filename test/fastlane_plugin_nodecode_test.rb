# frozen_string_literal: true

require_relative "test_helper"

class FastlanePluginNodecodeTest < Minitest::Test
  def setup
    Fastlane::Actions.lane_context.clear
  end

  def with_mock_server
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    requests = []

    thread = Thread.new do
      loop do
        client = server.accept
        request_line = client.gets
        next unless request_line

        method, path, _proto = request_line.split(" ", 3)
        headers = {}
        while (line = client.gets) && line != "\r\n"
          k, v = line.split(":", 2)
          headers[k.downcase] = v.strip if k && v
        end
        body_len = headers["content-length"].to_i
        body = body_len > 0 ? client.read(body_len) : ""
        req = { method: method, path: path, headers: headers, body: body }
        requests << req

        resp = if path == "/v1/models"
                 { "object" => "list", "data" => [{ "id" => "nodecode-cyber-v1", "context_length" => 1_048_576 }] }
               elsif body.include?("Commits:")
                 { "choices" => [{ "message" => { "content" => "- Added offline mode." } }] }
               elsif body.include?("Inspect privacy manifest")
                 { "choices" => [{ "message" => { "content" => "Manifest looks clean." } }] }
               else
                 audit = {
                   "summary" => "ATS disabled and missing certificate pinning.",
                   "findings" => [
                     {
                       "severity" => "medium",
                       "category" => "network",
                       "location" => "Info.plist",
                       "title" => "No pinned TLS domains",
                       "detail" => "Consider pinning API domains.",
                       "remediation" => "Configure NSPinnedDomains."
                     }
                   ]
                 }
                 { "choices" => [{ "message" => { "content" => "```json\n#{JSON.generate(audit)}\n```" } }] }
               end

        json_str = JSON.generate(resp)
        client.write(
          "HTTP/1.1 200 OK\r\n"           "Content-Type: application/json\r\n"           "Content-Length: #{json_str.bytesize}\r\n"           "Connection: close\r\n\r\n#{json_str}"
        )
        client.close
      rescue IOError, Errno::EBADF
        break
      end
    end

    yield "http://127.0.0.1:#{port}/v1", requests
  ensure
    server&.close
    thread&.join(1)
  end

  def run_with_defaults(action_class, overrides = {})
    params = if defined?(FastlaneCore::Configuration)
               FastlaneCore::Configuration.create(action_class.available_options, overrides)
             else
               h = {}
               Array(action_class.available_options).each { |opt| h[opt.key] = opt.default_value }
               h.merge(overrides)
             end
    action_class.run(params)
  end

  def with_temp_git_repo
    Dir.mktmpdir("fl-nodecode-") do |dir|
      git = lambda do |*args|
        out, err, st = Open3.capture3("git", *args, chdir: dir)
        raise "git #{args.join(' ')} failed: #{err}" unless st.success?

        out
      end
      git.call("init")
      git.call("config", "user.name", "Test Bot")
      git.call("config", "user.email", "test@example.com")

      File.write(File.join(dir, "App.swift"), "let version = 1\n")
      git.call("add", ".")
      git.call("commit", "-m", "Initial app scaffold")
      git.call("tag", "v1.0.0")

      File.write(File.join(dir, "Info.plist"), "<dict><key>NSAllowsArbitraryLoads</key><true/></dict>\n")
      git.call("add", ".")
      git.call("commit", "-m", "Add Info.plist and offline mode")

      yield dir
    end
  end

  def test_plugin_loads_all_four_actions_and_helper
    classes = Fastlane::Nodecode.all_classes
    assert_equal 5, classes.length
    assert_equal "1.0.0", Fastlane::Nodecode::VERSION
    assert defined?(Fastlane::Actions::NodecodeCyberAuditAction)
    assert defined?(Fastlane::Actions::NodecodeReleaseNotesAction)
    assert defined?(Fastlane::Actions::NodecodePromptAction)
    assert defined?(Fastlane::Actions::NodecodeModelsAction)
    assert defined?(Fastlane::Helper::NodecodeHelper)

    [
      Fastlane::Actions::NodecodeCyberAuditAction,
      Fastlane::Actions::NodecodeReleaseNotesAction,
      Fastlane::Actions::NodecodePromptAction,
      Fastlane::Actions::NodecodeModelsAction
    ].each do |klass|
      assert_kind_of String, klass.description
      refute_empty klass.description
      assert_equal ["Foresight Labs"], klass.authors
      assert klass.is_supported?(:ios)
      assert klass.is_supported?(:android)
      assert klass.is_supported?(:mac)
    end
  end

  def test_base_url_rejects_non_https_remote_hosts
    err = assert_raises(FastlaneCore::Interface::FastlaneError) do
      Fastlane::Helper::NodecodeHelper.validate_base_url!("http://api.example.com/v1")
    end
    assert_match(/must use https/, err.message)

    assert_equal "https://api.nodecode.ai/v1",
                 Fastlane::Helper::NodecodeHelper.validate_base_url!("https://api.nodecode.ai/v1/")
    assert_equal "http://127.0.0.1:8080/v1",
                 Fastlane::Helper::NodecodeHelper.validate_base_url!("http://127.0.0.1:8080/v1")
  end

  def test_missing_api_key_raises_clean_error
    old = ENV.delete("NODECODE_API_KEY")
    err = assert_raises(FastlaneCore::Interface::FastlaneError) do
      Fastlane::Helper::NodecodeHelper.build_client(api_key: nil, require_auth: true)
    end
    assert_match(/Missing Nodecode API key/, err.message)
  ensure
    ENV["NODECODE_API_KEY"] = old if old
  end

  def test_static_mobile_scanner_detects_insecure_flags_and_secrets
    sample = <<~XML
      <dict><key>NSAllowsArbitraryLoads</key><true/></dict>
      <application android:usesCleartextTraffic="true" android:debuggable="true" android:allowBackup="true" />
      -----BEGIN RSA PRIVATE KEY-----
    XML
    findings = Fastlane::Helper::NodecodeHelper.scan_mobile_patterns(sample, source_label: "manifest")
    titles = findings.map { |f| f["title"] }
    assert_equal 5, findings.length
    assert_includes titles, "iOS App Transport Security disabled (NSAllowsArbitraryLoads)"
    assert_includes titles, "Android cleartext traffic enabled"
    assert_includes titles, "Android application marked debuggable"
    assert_includes titles, "Android allowBackup enabled"
    assert_includes titles, "Hardcoded PEM private key detected"
    assert_equal "critical", Fastlane::Helper::NodecodeHelper.compute_max_severity(findings)
  end

  def test_cyber_audit_offline_mode_and_fail_on_gate
    with_temp_git_repo do |dir|
      report_path = File.join(dir, "out", "audit.md")
      result = run_with_defaults(
        Fastlane::Actions::NodecodeCyberAuditAction,
        working_directory: dir,
        base_ref: "v1.0.0",
        head_ref: "HEAD",
        offline_only: true,
        output_path: report_path
      )

      assert_equal "high", result["max_severity"]
      assert_equal 1, result["findings"].length
      assert File.file?(report_path)
      assert_includes File.read(report_path), "NSAllowsArbitraryLoads"
      assert_equal "high", Fastlane::Actions.lane_context[Fastlane::Actions::SharedValues::NODECODE_AUDIT_MAX_SEVERITY]

      err = assert_raises(FastlaneCore::Interface::FastlaneError) do
        run_with_defaults(
          Fastlane::Actions::NodecodeCyberAuditAction,
          working_directory: dir,
          base_ref: "v1.0.0",
          head_ref: "HEAD",
          offline_only: true,
          fail_on: "high"
        )
      end
      assert_match(/failed gate/, err.message)
    end
  end

  def test_cyber_audit_mock_http_end_to_end
    with_temp_git_repo do |dir|
      with_mock_server do |base_url, requests|
        result = run_with_defaults(
          Fastlane::Actions::NodecodeCyberAuditAction,
          api_key: "test-key-123",
          base_url: base_url,
          working_directory: dir,
          base_ref: "v1.0.0",
          head_ref: "HEAD"
        )

        assert_equal 1, requests.length
        assert_equal "/v1/chat/completions", requests[0][:path]
        assert_equal "Bearer test-key-123", requests[0][:headers]["authorization"]
        assert_equal "high", result["max_severity"]
        assert_equal 2, result["findings"].length
        assert_equal "ATS disabled and missing certificate pinning.", result["summary"]
      end
    end
  end

  def test_release_notes_action_sets_shared_values_and_writes_file
    with_temp_git_repo do |dir|
      notes_path = File.join(dir, "release_notes.txt")
      with_mock_server do |base_url, requests|
        notes = run_with_defaults(
          Fastlane::Actions::NodecodeReleaseNotesAction,
          api_key: "test-key-456",
          base_url: base_url,
          working_directory: dir,
          from_ref: "v1.0.0",
          to_ref: "HEAD",
          max_chars: 120,
          output_path: notes_path
        )

        assert_equal 1, requests.length
        body = JSON.parse(requests[0][:body])
        assert_equal "nodecode-cyber-v1", body["model"]
        assert_includes body["messages"][1]["content"], "Add Info.plist and offline mode"
        assert_equal "- Added offline mode.", notes
        assert_equal notes, Fastlane::Actions.lane_context[Fastlane::Actions::SharedValues::NODECODE_RELEASE_NOTES]
        assert_equal notes, Fastlane::Actions.lane_context[Fastlane::Actions::SharedValues::FL_CHANGELOG]
        assert_equal "- Added offline mode.\n", File.read(notes_path)
      end
    end
  end

  def test_prompt_action_reads_input_files_and_returns_response
    Dir.mktmpdir("fl-prompt-") do |dir|
      sample_file = File.join(dir, "PrivacyInfo.xcprivacy")
      File.write(sample_file, "<plist><dict/></plist>")
      out_file = File.join(dir, "result.md")

      with_mock_server do |base_url, requests|
        answer = run_with_defaults(
          Fastlane::Actions::NodecodePromptAction,
          api_key: "test-key-789",
          base_url: base_url,
          prompt: "Inspect privacy manifest.",
          system_prompt: "Be concise.",
          input_files: [sample_file],
          output_path: out_file
        )

        assert_equal 1, requests.length
        body = JSON.parse(requests[0][:body])
        assert_equal 2, body["messages"].length
        assert_includes body["messages"][1]["content"], "<plist><dict/></plist>"
        assert_equal "Manifest looks clean.", answer
        assert_equal answer, Fastlane::Actions.lane_context[Fastlane::Actions::SharedValues::NODECODE_PROMPT_RESPONSE]
        assert_equal "Manifest looks clean.\n", File.read(out_file)
      end
    end
  end

  def test_models_action_mock_and_optional_live_smoke
    with_mock_server do |base_url, requests|
      models = run_with_defaults(
        Fastlane::Actions::NodecodeModelsAction,
        base_url: base_url
      )
      assert_equal 1, requests.length
      assert_equal "GET", requests[0][:method]
      assert_equal "/v1/models", requests[0][:path]
      assert_equal ["nodecode-cyber-v1"], models.map { |m| m["id"] }
      assert_equal models, Fastlane::Actions.lane_context[Fastlane::Actions::SharedValues::NODECODE_MODELS]
    end

    if ENV["NODECODE_LIVE_TEST"] == "1"
      live_models = run_with_defaults(Fastlane::Actions::NodecodeModelsAction)
      ids = live_models.map { |m| m["id"] }
      assert_includes ids, "nodecode-cyber-v1"
    end
  end
end
