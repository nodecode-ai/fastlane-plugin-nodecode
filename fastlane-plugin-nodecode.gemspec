# frozen_string_literal: true

lib = File.expand_path("lib", __dir__)
$LOAD_PATH.unshift(lib) unless $LOAD_PATH.include?(lib)
require "fastlane/plugin/nodecode/version"

Gem::Specification.new do |spec|
  spec.name          = "fastlane-plugin-nodecode"
  spec.version       = Fastlane::Nodecode::VERSION
  spec.authors       = ["Foresight Labs"]
  spec.email         = ["hi@nodecode.ai"]

  spec.summary       = "Run Nodecode Cyber v1 mobile security audits, ZDR release notes, and AI prompts inside Fastlane lanes"
  spec.description   = <<~DESC.strip
    Fastlane plugin for the Nodecode inference API (Cyber v1, Decide v1) by Foresight Labs
    (based in the EU, architectural Zero Data Retention, zero KYC). Audit iOS and Android
    diffs, manifests, and secrets before shipping to TestFlight or Google Play, generate
    concise release notes from git commits, and run ZDR prompts directly inside your Fastfile.
  DESC
  spec.homepage      = "https://nodecode.ai/"
  spec.license       = "MIT"

  spec.files         = Dir["lib/**/*"] + %w[README.md LICENSE]
  spec.require_paths = ["lib"]
  spec.required_ruby_version = ">= 3.3.0"

  spec.metadata = {
    "homepage_uri" => "https://nodecode.ai/",
    "source_code_uri" => "https://github.com/nodecode-ai/fastlane-plugin-nodecode",
    "documentation_uri" => "https://nodecode.ai/docs/cyber",
    "bug_tracker_uri" => "https://github.com/nodecode-ai/fastlane-plugin-nodecode/issues",
    "changelog_uri" => "https://github.com/nodecode-ai/fastlane-plugin-nodecode/releases"
  }

  # Do not add a runtime dependency on fastlane or fastlane_re
  # to avoid circular dependencies.
  spec.add_dependency "nodecode", "~> 0.1"
end
