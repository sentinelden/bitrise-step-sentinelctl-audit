# Changelog

## [Unreleased]

### Added

- The step: audits the build step's `.ipa`, `.aab` or `.apk` (or a named file)
  with sentinelctl, writes SARIF, a CycloneDX SBOM, JSON and Markdown reports
  to the deploy directory, and fails on findings at a threshold, a policy or a
  missing protection. Installs the CLI with Homebrew on macOS, or downloads the
  Linux CLI 1.22.0 and checks it against a pinned SHA-256.
