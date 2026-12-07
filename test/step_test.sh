#!/bin/bash
# Runs step.sh as Bitrise would, with inputs as environment variables, a
# stand-in sentinelctl on PATH and a stand-in envman that records outputs.
#   test/step_test.sh                 the stand-in only
#   test/step_test.sh --real <app>    also the installed sentinelctl on a real app
set -uo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
work="$(cd "$(mktemp -d)" && pwd -P)"
trap 'rm -rf "$work"' EXIT
passed=0
failed=0
check() {
    if [ "$2" -eq 0 ]; then passed=$((passed + 1)); echo "ok    $1"
    else failed=$((failed + 1)); echo "FAIL  $1"; fi
}

mkdir -p "$work/bin"
cat > "$work/bin/sentinelctl" <<'SH'
#!/bin/bash
printf '%s|' "$@" >> "$FAKE_LOG"; echo >> "$FAKE_LOG"
cmd="$1"; shift
case "$cmd" in
  audit)
    while [ $# -gt 0 ]; do
      if [ "$1" = "--json" ]; then printf '{"band": "C", "findingCount": 7, "findings": []}' > "$2"; fi
      shift
    done
    exit "${FAKE_AUDIT_EXIT:-0}" ;;
  protections) echo "gate: protections"; exit "${FAKE_PROTECTIONS_EXIT:-0}" ;;
esac
exit 64
SH
cat > "$work/bin/envman" <<'SH'
#!/bin/bash
# envman add --key K --value V
echo "$3=$5" >> "$ENVMAN_LOG"
SH
chmod +x "$work/bin/sentinelctl" "$work/bin/envman"
: > "$work/app.apk"

# step <name> [VAR=value ...]: runs step.sh in a clean environment.
step() {
    local name="$1"; shift
    mkdir -p "$work/$name"
    env -i PATH="$work/bin:/usr/bin:/bin" HOME="$work" FAKE_LOG="$work/$name/calls.log" \
        ENVMAN_LOG="$work/$name/envman.log" BITRISE_DEPLOY_DIR="$work/$name/deploy" "$@" \
        /bin/bash "$here/step.sh" > "$work/$name/out.txt" 2>&1
}

step clean BITRISE_APK_PATH="$work/app.apk"; check "a clean audit passes" $?
grep -q "^audit|$work/app.apk|--min|high|--sarif|$work/clean/deploy/sentinel-reports/sentinel-report.sarif|" "$work/clean/calls.log"
check "the build step's APK is audited, reports go to the deploy directory" $?
grep -q "^SENTINELCTL_FINDING_COUNT=7$" "$work/clean/envman.log"; check "the finding count is exported" $?
grep -q "^SENTINELCTL_SARIF_PATH=$work/clean/deploy/sentinel-reports/sentinel-report.sarif$" "$work/clean/envman.log"; check "the SARIF path is exported" $?

step gate binary_path="$work/app.apk" require_protections="anti-debug, runtime-guard" FAKE_AUDIT_EXIT=2
test $? -eq 2; check "findings at the threshold fail the step" $?
grep -q "^protections|$work/app.apk|--require|anti-debug,runtime-guard|" "$work/gate/calls.log"; check "the protections gate still runs" $?
test -s "$work/gate/deploy/sentinel-reports/sentinel-protections.txt"; check "the protections report is written" $?
grep -q "SENTINELCTL_EXIT_CODE=2" "$work/gate/envman.log"; check "outputs are exported even when failing" $?

step reportonly binary_path="$work/app.apk" fail_build=no FAKE_AUDIT_EXIT=2; check "fail_build no reports without failing" $?

step badinput binary_path="$work/app.apk" fail_build=no FAKE_AUDIT_EXIT=1
test $? -eq 1; check "an exit that is not a gate fails even with fail_build no" $?

step options binary_path="$work/app.apk" severity_threshold=medium policy=strict \
    rule_packs="a.json,b.json" rule_pack_keys="K1" notes="n.json"
grep -q "|--min|medium|.*|--policy|strict|--rules|a.json|--rules|b.json|--rules-key|K1|--notes|n.json|$" "$work/options/calls.log"
check "every option reaches the command" $?

step order BITRISE_IPA_PATH="$work/app.apk" BITRISE_APK_PATH="/nowhere.apk"; check "the IPA is preferred when both are set" $?

step nobuild; test $? -eq 1; check "no build fails" $?
grep -q "run an Xcode Archive or Android Build step first" "$work/nobuild/out.txt"; check "and says what to do" $?

step badvalue binary_path="$work/app.apk" severity_threshold=urgent; test $? -eq 1; check "an unknown severity fails" $?
test ! -e "$work/badvalue/calls.log"; check "before sentinelctl runs" $?
step badprotection binary_path="$work/app.apk" require_protections=telepathy; test $? -eq 1; check "an unknown protection fails" $?

# The download path's checks, without downloading: source the step and call
# its functions.
( source "$here/step.sh"
  printf 'payload' > "$work/asset"
  verify_digest "$work/asset" "$(sha256_of "$work/asset")" ) ; check "a matching digest passes" $?
( source "$here/step.sh"; verify_digest "$work/asset" "$CLI_SHA256_AMD64" ); test $? -ne 0; check "a swapped asset is refused" $?
( source "$here/step.sh"; read -r a d <<< "$(linux_asset)"; [ -n "$a" ] && [ ${#d} -eq 64 ] ); check "each architecture has a pinned 64-character digest" $?

if [ "${1:-}" = "--real" ]; then
    mkdir -p "$work/real"
    env -i PATH="$(dirname "$(command -v sentinelctl)"):/usr/bin:/bin" HOME="$HOME" BITRISE_DEPLOY_DIR="$work/real/deploy" \
        binary_path="$2" require_protections=anti-debug fail_build=no /bin/bash "$here/step.sh" > "$work/real/out.txt" 2>&1
    check "the installed sentinelctl audits a real app" $?
    for f in sentinel-report.sarif sentinel-sbom.cyclonedx.json sentinel-report.json sentinel-report.md sentinel-protections.txt; do
        test -s "$work/real/deploy/sentinel-reports/$f"; check "real run wrote $f" $?
    done
    grep "finding(s)" "$work/real/out.txt"
fi

echo "$passed passed, $failed failed"
test "$failed" -eq 0
