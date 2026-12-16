#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Why upstream's `make check` (test/Makefile.am, ~80 shell tests) is not run here, by group:
#  * Every test except checkself.sh boots finit as PID 1 in a chroot through test/lib/start.sh
#    (`unshare` user+mount+pid+net namespaces, uid map via newuidmap) and asserts with
#    `texec initctl ...` inside it. In this image unshare(CLONE_NEWUSER) fails with
#    "unshare failed: Operation not permitted" both in the `docker build` RUN step that runs this
#    script and under plain `docker run` (default seccomp, no CAP_SYS_ADMIN), and uidmap
#    (newuidmap/newgidmap) is not installed. That covers conf-*, tmpfiles-*, keventd.sh,
#    dbus-* and the service/runlevel tests alike.
#  * The sysroot they boot (test/setup-sysroot.sh -> test/lib/sysroot.mk) `wget`s a pinned
#    busybox-x86_64 from github.com/troglobit/busybox-builder, checked by sha256: the PATCH
#    rebuild is offline, and Debian's busybox-static is a different build, so the hash fails.
#  * tmpfiles-* also need the testserv plugin (--enable-testserv-plugin), keventd.sh needs
#    `ip link add` in a network namespace, dbus-broker.sh a host dbus-daemon.
#  * checkself.sh runs shellcheck over the test scripts (not in the image; lints, asserts nothing
#    about finit). fuzz-msg-parse.sh is the one that needs none of the above: check 3 runs it.
# What this script runs instead, on the same code those groups drive: the libink client/server
# round trip (dbus-*), tmpfiles --dry-run (tmpfiles-*), the .conf parser on the files
# conf-if.sh/conf-format.sh write (conf-*), and keventd's uevent + udev rules engine (keventd.sh).

# The oracle binaries were built by mayhem/build.sh with NORMAL flags into mayhem/build/test.
T="$SRC/mayhem/build/test"
E="$SRC/mayhem/tests"
for b in link_selftest fuzz-msg-parse tmpfiles conf_oracle kev_oracle; do
  if [ ! -x "$T/$b" ]; then
    echo "missing $T/$b — mayhem/build.sh did not build the oracle" >&2
    emit_ctrf "finit-mayhem-oracle" 0 1 0
    exit 1
  fi
done

passed=0 failed=0
check() {  # check <name> <expected-file> <command...>: stdout must equal the expected file
  local name="$1" exp="$2" out; shift 2
  out="$("$@" 2>/dev/null)"
  if [ "$out" = "$(cat "$exp")" ]; then
    echo "PASS $name"; passed=$((passed + 1))
  else
    echo "FAIL $name"; diff <(printf '%s\n' "$out") "$exp" | head -20; failed=$((failed + 1))
  fi
}

# 1) libink known answers: real server + real client over a unix socket (Echo, Add, InvalidArgs,
#    UnknownMethod, the bus Hello unique name, Peer.Ping).
check libink-roundtrip "$E/link-selftest.expected" "$T/link_selftest"

# 2) tmpfiles.d parser: --dry-run prints exactly what it would remove/clean/create.
scratch="$(mktemp -d)"
check tmpfiles-dry-run "$E/tmpfiles-oracle.expected" \
  "$T/tmpfiles" --dry-run --create --clean --remove "$E/tmpfiles-oracle.conf"
# ... and the dry run touched nothing.
if [ -z "$(cd "$scratch" && "$T/tmpfiles" --dry-run --create "$E/tmpfiles-oracle.conf" >/dev/null 2>&1; ls -A "$scratch")" ]; then
  echo "PASS tmpfiles-dry-run-no-side-effects"; passed=$((passed + 1))
else
  echo "FAIL tmpfiles-dry-run-no-side-effects"; failed=$((failed + 1))
fi
rm -rf "$scratch"

# 3) Upstream's own __msg_parse contract sweep (test/fuzz-msg-parse.sh): it aborts on any
#    violation; a refused frame must also print nothing.
if out="$("$T/fuzz-msg-parse" 2>&1)" && [ -z "$out" ]; then
  echo "PASS fuzz-msg-parse-sweep"; passed=$((passed + 1))
else
  echo "FAIL fuzz-msg-parse-sweep"; failed=$((failed + 1))
fi

# 4) finit .conf parser (src/conf.c + legacy.c via conf_parse_file): the service blocks of
#    upstream's test/conf-if.sh (if = name / !name / condition / <brackets> / mixed: exactly
#    anchor, byname and bycond load, as conf-if.sh asserts), conf-format.sh's env {} alias, a
#    full service block (conditions, exec-start-pre, pidfile, restart-max), the typo it says
#    must be rejected (rc=1, nothing registered), and the legacy one-line format.
check conf-parse "$E/conf-oracle.expected" "$T/conf_oracle" "$E"/conf/*.conf

# 5) keventd: uevent_parse on a fixed netlink datagram, rules_load of a fixed .rules file
#    (match/assign/append/final operators, globs, alternatives, GOTO/LABEL, RUN{builtin}) and
#    the result of rules_apply (MODE := locks out the later 0666, GOTO skips ENV{ID_SKIPPED}).
check keventd-rules "$E/kev-oracle.expected" "$T/kev_oracle" "$E/kev-oracle.rules"

emit_ctrf "finit-mayhem-oracle" "$passed" "$failed" 0
