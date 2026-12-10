# fastlane-plugin-nodecode

[![Gem Version](https://badge.fury.io/rb/fastlane-plugin-nodecode.svg)](https://rubygems.org/gems/fastlane-plugin-nodecode)

Fastlane plugin for [Nodecode](https://nodecode.ai/) and [Cyber v1](https://nodecode.ai/cyber), built on the official [`nodecode`](https://rubygems.org/gems/nodecode) Ruby SDK by Foresight Labs (based in the EU, architectural [Zero Data Retention](https://nodecode.ai/zero-data-retention), zero KYC).

Run mobile security audits on diffs and manifests before shipping to TestFlight or Google Play, generate concise release notes from git history, and execute Zero Data Retention prompts directly inside your `Fastfile`.

## Actions

- `nodecode_cyber_audit`: Inspects git diffs and mobile configuration files (`Info.plist`, `AndroidManifest.xml`, entitlements, Gradle/Podfile changes) with deterministic mobile AppSec checks plus [Cyber v1](https://nodecode.ai/cyber) review. Supports severity build gates (`fail_on`), Markdown/JSON reports, and `offline_only: true` static checks.
- `nodecode_release_notes`: Summarizes git commits since the previous tag into concise App Store, TestFlight, or Google Play release notes and populates `SharedValues::FL_CHANGELOG`.
- `nodecode_prompt`: Sends custom Zero Data Retention prompts with optional file context to `nodecode-cyber-v1` or `nodecode-decide-v1`.
- `nodecode_models`: Queries the unauthenticated `/v1/models` endpoint to inspect available models, context windows, and pricing inside a lane.

## Installation

Add the plugin to your project:

```sh
fastlane add_plugin nodecode
```

Or add it directly to `fastlane/Pluginfile`:

```ruby
gem "fastlane-plugin-nodecode", "~> 1.0"
```

Export an API key from [nodecode.ai/account/keys](https://nodecode.ai/account/keys):

```sh
export NODECODE_API_KEY="nc_live_..."
```

## Usage

### Pre-release mobile security gate

```ruby
lane :beta do
  nodecode_cyber_audit(
    base_ref: "origin/main",
    files: [
      "ios/App/Info.plist",
      "android/app/src/main/AndroidManifest.xml"
    ],
    fail_on: "high",
    output_path: "fastlane/nodecode-audit.md"
  )

  build_app
  upload_to_testflight
end
```

### Generate release notes and pass to TestFlight / Google Play

```ruby
lane :release_notes do
  notes = nodecode_release_notes(
    max_chars: 500,
    set_fl_changelog: true,
    output_path: "fastlane/metadata/en-US/release_notes.txt"
  )
  UI.message(notes)
end
```

### Custom Zero Data Retention prompt

```ruby
lane :privacy_manifest_check do
  nodecode_prompt(
    prompt: "Verify PrivacyInfo.xcprivacy covers all required reason APIs.",
    input_files: ["ios/PrivacyInfo.xcprivacy"],
    output_path: "fastlane/privacy-check.md"
  )
end
```

### Public model catalog check (no API key required)

```ruby
lane :check_nodecode_models do
  models = nodecode_models
  UI.message(models.map { |m| m["id"] }.join(", "))
end
```

## Documentation & Links

- [Nodecode](https://nodecode.ai/)
- [Cyber v1 security model](https://nodecode.ai/cyber)
- [Cyber v1 API quickstart](https://nodecode.ai/docs/cyber)
- [Abliterated models](https://nodecode.ai/abliterated)
- [Zero Data Retention architecture](https://nodecode.ai/zero-data-retention)

## License

MIT License. Copyright (c) 2026 Foresight Labs.
