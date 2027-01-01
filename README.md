# SentinelDen sentinelctl audit, a Bitrise step

> Audit your iOS or Android build on Bitrise with `sentinelctl`, the free
> SentinelDen Studio CLI. The build fails on findings at your threshold, a
> failing policy or a missing protection. The app is never uploaded.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Usage

Add the step after the step that builds your app. It audits the first of
`$BITRISE_IPA_PATH`, `$BITRISE_AAB_PATH` and `$BITRISE_APK_PATH`, or the file
you name in `binary_path`:

```yaml
workflows:
  primary:
    steps:
    - xcode-archive@5: {}
    - git::https://github.com/sentinelden/bitrise-step-sentinelctl-audit.git@0.1.0:
        title: SentinelDen audit
        inputs:
        - severity_threshold: high
        - require_protections: anti-debug,runtime-guard
```

The reports land in `$BITRISE_DEPLOY_DIR/sentinel-reports`, so the deploy step
keeps them as build artifacts.

## Inputs

| Input | Default | Notes |
|---|---|---|
| `binary_path` | the build step's output | `.ipa`, `.app`, `.apk`, `.aab` or Mach-O |
| `severity_threshold` | `high` | Fail at this severity or above: `critical`, `high`, `medium`, `low`, `info` |
| `policy` | empty | `standard` (no criticals), `strict` (no critical or high, no broken crypto) or a policy JSON file |
| `require_protections` | empty | Comma-separated: `jailbreak-detection`, `anti-debug`, `hook-detection`, `tamper-detection`, `certificate-pinning`, `attestation`, `runtime-guard` |
| `rule_packs`, `rule_pack_keys` | empty | Rule packs exported from Studio, and the keys they must be signed with. With a key set, any other pack is refused |
| `notes` | empty | Notes exported from Studio's Research workbench. Each note becomes a finding that says whether its evidence still holds |
| `fail_build` | `yes` | `no` reports without failing the build |
| `output_dir` | `$BITRISE_DEPLOY_DIR/sentinel-reports` | Where the reports are written |

## Outputs

`SENTINELCTL_EXIT_CODE`, `SENTINELCTL_FINDING_COUNT`, `SENTINELCTL_SARIF_PATH`,
`SENTINELCTL_SBOM_PATH`, `SENTINELCTL_JSON_PATH` and `SENTINELCTL_MARKDOWN_PATH`.
The report names match the GitHub Action's and the fastlane plugin's.

## When the step fails

- **A gate failed** (exit code 2): findings at or above the threshold, a policy
  or a missing protection. Every gate runs first, and the reports and outputs
  are written either way. Set `fail_build` to `no` to report only.
- **sentinelctl could not run** (exit code 1), for example a missing build or a
  rule pack that fails verification. This fails even with `fail_build: no`.

## Where sentinelctl comes from

If `sentinelctl` is already on `PATH`, the step uses it. On macOS stacks it
installs it with Homebrew (`sentinelden/tap/sentinelctl`). On Linux stacks it
downloads the static CLI 1.22.0 from the
[sentinelctl-action releases](https://github.com/sentinelden/sentinelctl-action/releases)
and checks it against a SHA-256 pinned in `step.sh` before running it; a binary
that does not match is never run.

## Privacy

The audit runs on the Bitrise machine. The app is never uploaded. The only
network call the step makes is installing the CLI when it is missing.

## Development

```bash
test/step_test.sh                        # a stand-in sentinelctl and envman
test/step_test.sh --real path/to/app.apk # also the installed sentinelctl
```

The tests run under macOS's bash 3.2 as well as Linux's bash.

## License

The step is MIT licensed. `sentinelctl` is free and ships under its own license.
