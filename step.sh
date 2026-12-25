#!/bin/bash
# Bitrise step: audits the build with sentinelctl, the free SentinelDen Studio
# CLI, and fails on findings at the threshold or a failed gate. Inputs arrive as
# environment variables (step.yml). Works with macOS's bash 3.2.
set -uo pipefail

# The Linux CLI this step downloads when sentinelctl is not installed, and the
# SHA-256 of each binary. The .sha256 published beside a binary comes from the
# same release, so a digest pinned here is what catches a swapped asset.
CLI_VERSION="1.21.0"
CLI_SHA256_AMD64="edd70a628454a2a55fc5cb5a59350b94907cacd13556f71058cf261e993ebeb5"
CLI_SHA256_ARM64="205ccd2b8d1662c6ea53d93e180e61478c477b0bb06434e1ae8adb3bbd03f049"
CLI_BASE="https://github.com/sentinelden/sentinelctl-action/releases/download/cli-v${CLI_VERSION}"

PROTECTIONS="jailbreak-detection anti-debug hook-detection tamper-detection certificate-pinning attestation runtime-guard"
SEVERITIES="critical high medium low info"

fail() { echo "sentinelctl step: $*" >&2; exit 1; }

# one_of <value> <space-separated allowed values>
one_of() { case " $2 " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
    else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# The build to audit: the input, else the first output a build step exported.
pick_binary() {
    local candidate
    for candidate in "${binary_path:-}" "${BITRISE_IPA_PATH:-}" "${BITRISE_AAB_PATH:-}" "${BITRISE_APK_PATH:-}"; do
        if [ -n "$candidate" ]; then echo "$candidate"; return 0; fi
    done
    return 1
}

# Echoes the asset name and its pinned digest for this machine's architecture.
linux_asset() {
    case "$(uname -m)" in
        aarch64|arm64) echo "sentinelctl-arm64 $CLI_SHA256_ARM64" ;;
        *) echo "sentinelctl-amd64 $CLI_SHA256_AMD64" ;;
    esac
}

# verify_digest <file> <expected sha256>: fails closed on any mismatch.
verify_digest() { [ "$(sha256_of "$1")" = "$2" ]; }

install_sentinelctl() {
    if command -v sentinelctl >/dev/null 2>&1; then command -v sentinelctl; return 0; fi
    if [ "$(uname -s)" = "Darwin" ]; then
        brew install sentinelden/tap/sentinelctl >&2 || fail "brew install sentinelden/tap/sentinelctl failed"
        command -v sentinelctl
        return 0
    fi
    local asset digest dir
    read -r asset digest <<< "$(linux_asset)"
    dir="$(mktemp -d)"
    curl -fsSL -o "$dir/$asset" "$CLI_BASE/$asset" >&2 || fail "could not download $asset $CLI_VERSION"
    verify_digest "$dir/$asset" "$digest" || fail "$asset does not match the SHA-256 pinned in this step; not running it"
    chmod +x "$dir/$asset"
    echo "$dir/$asset"
}

export_output() { # key value
    if command -v envman >/dev/null 2>&1; then envman add --key "$1" --value "$2"; fi
}

main() {
    local threshold="${severity_threshold:-high}"
    one_of "$threshold" "$SEVERITIES" || fail "severity_threshold must be one of: $SEVERITIES"
    local fail_build="${fail_build:-yes}"
    one_of "$fail_build" "yes no" || fail "fail_build must be yes or no"
    if [ -n "${policy:-}" ] && ! one_of "$policy" "standard strict" && [ ! -f "$policy" ]; then
        fail "policy must be standard, strict or an existing JSON file"
    fi
    local required="" p
    for p in $(echo "${require_protections:-}" | tr ',\n' '  '); do
        one_of "$p" "$PROTECTIONS" || fail "unknown protection: $p (known: $PROTECTIONS)"
        required="${required:+$required,}$p"
    done

    local binary
    binary="$(pick_binary)" || fail "no build to audit: set binary_path, or run an Xcode Archive or Android Build step first"
    [ -e "$binary" ] || fail "no build at $binary"

    local tool
    tool="$(install_sentinelctl)" || exit 1
    local out="${output_dir:-${BITRISE_DEPLOY_DIR:-.}/sentinel-reports}"
    mkdir -p "$out"

    local args=(audit "$binary" --min "$threshold"
        --sarif "$out/sentinel-report.sarif" --sbom "$out/sentinel-sbom.cyclonedx.json"
        --json "$out/sentinel-report.json" --markdown "$out/sentinel-report.md")
    [ -n "${policy:-}" ] && args+=(--policy "$policy")
    for p in $(echo "${rule_packs:-}" | tr ',\n' '  '); do args+=(--rules "$p"); done
    for p in $(echo "${rule_pack_keys:-}" | tr ',\n' '  '); do args+=(--rules-key "$p"); done
    [ -n "${notes:-}" ] && args+=(--notes "$notes")

    local audit_exit=0 gate_failures=""
    echo "\$ $tool ${args[*]}"
    "$tool" "${args[@]}" || audit_exit=$?
    case "$audit_exit" in
        0) ;;
        2) gate_failures="findings at $threshold or above, or a failing policy" ;;
        *) fail "sentinelctl audit could not run (exit $audit_exit)" ;;
    esac

    # The protections gate runs even when the audit gate failed, as in the
    # GitHub Action: a failing gate is still a report worth reading.
    if [ -n "$required" ]; then
        local gate_exit=0
        "$tool" protections "$binary" --require "$required" > "$out/sentinel-protections.txt" 2>&1 || gate_exit=$?
        cat "$out/sentinel-protections.txt"
        case "$gate_exit" in
            0) ;;
            2) gate_failures="${gate_failures:+$gate_failures; }a required protection is missing" ;;
            *) fail "sentinelctl protections could not run (exit $gate_exit)" ;;
        esac
    fi

    local count
    count="$(grep -o '"findingCount"[[:space:]]*:[[:space:]]*[0-9]*' "$out/sentinel-report.json" 2>/dev/null | head -1 | grep -o '[0-9]*$')"
    export_output SENTINELCTL_EXIT_CODE "$audit_exit"
    export_output SENTINELCTL_FINDING_COUNT "${count:-0}"
    export_output SENTINELCTL_SARIF_PATH "$out/sentinel-report.sarif"
    export_output SENTINELCTL_SBOM_PATH "$out/sentinel-sbom.cyclonedx.json"
    export_output SENTINELCTL_JSON_PATH "$out/sentinel-report.json"
    export_output SENTINELCTL_MARKDOWN_PATH "$out/sentinel-report.md"
    echo "sentinelctl: ${count:-0} finding(s). Reports are in $out"

    if [ -n "$gate_failures" ]; then
        if [ "$fail_build" = "yes" ]; then
            echo "sentinelctl gate failed: $gate_failures." >&2
            exit 2
        fi
        echo "sentinelctl gate failed: $gate_failures. Not failing the build (fail_build: no)."
    fi
    return 0
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then main; fi
