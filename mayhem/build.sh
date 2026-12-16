#!/usr/bin/env bash
#
# mayhem/build.sh — build finit's fuzz targets and the functional oracle.
#
# Runs in the commit image as `mayhem` in /mayhem (CC/CXX/SANITIZER_FLAGS/LIB_FUZZING_ENGINE/
# STANDALONE_FUZZ_MAIN come from ghcr.io/savantenvs/base).  Idempotent and offline: every
# dependency (libite, libuev, libconfuse, blkid) is an apt -dev package baked into the image.
#
# Layout:
#   mayhem/build/          configure state (only config.h is used) + objects   (gitignored)
#   mayhem/out/<target>    libFuzzer binaries, <target>-standalone reproducers  (gitignored)
#   mayhem/out/tmpfiles    file-input target (SanCov-instrumented tmpfiles CLI)
#   mayhem/build/test/     oracle binaries, NORMAL flags, run by mayhem/test.sh
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

SRC="${SRC:-/mayhem}"
cd "$SRC"

B="$SRC/mayhem/build"
OUT="$SRC/mayhem/out"
T="$B/test"
mkdir -p "$B" "$OUT" "$T" "$B/kev-fuzz"

# 1) Upstream's autotools configure, only for config.h (paths, feature macros).  The
#    configure script itself is generated (gitignored), so regenerate it after a clean.
if [ ! -x configure ]; then
	./autogen.sh
fi
if [ ! -f "$B/config.h" ]; then
	(cd "$B" && "$SRC/configure" CC="$CC" CFLAGS="-O1" --with-keventd --enable-dbus \
		--disable-doc --disable-contrib)
fi

PKG_CFLAGS="$(pkg-config --cflags libite libuev)"
PKG_LIBS="$(pkg-config --libs libite libuev)"
BLKID_LIBS="$(pkg-config --libs blkid)"
CPP_COMMON="-D_XOPEN_SOURCE=600 -D_BSD_SOURCE -D_GNU_SOURCE -D_DEFAULT_SOURCE -I$B -I$SRC -I$SRC/src"
SAN="$SANITIZER_FLAGS $DEBUG_FLAGS -O1"
# Coverage instrumentation for code linked into a target that is not one compile command
# (the keventd objects, the tmpfiles CLI): the libFuzzer flag minus the runtime.
COV="${LIB_FUZZING_ENGINE//fuzzer/fuzzer-no-link}"

# LeakSanitizer off for every ASan binary (SPEC §6.2 item 15); ASan + UBSan stay on.
$CC $SAN -c "$SRC/mayhem/lsan_off.c" -o "$B/lsan_off.o"
$CC $SAN -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"

LIBINK=("$SRC"/libink/*.c)

# fuzz_one <name> <extra cflags> <sources...> : libFuzzer binary + -standalone reproducer.
fuzz_one() {
	local name="$1" extra="$2"; shift 2
	# shellcheck disable=SC2086
	$CC $SAN $extra $LIB_FUZZING_ENGINE "$@" "$B/lsan_off.o" -lpthread -o "$OUT/$name"
	# shellcheck disable=SC2086
	$CC $SAN $extra "$@" "$B/standalone_main.o" "$B/lsan_off.o" -lpthread -o "$OUT/$name-standalone"
}

# 2) libink (D-Bus wire protocol) — sources need no configure, as upstream CI builds them.
INK="-D_GNU_SOURCE -I$SRC/libink -I$SRC"
fuzz_one fuzz-msg-parse "$INK -DLINK_FUZZ_LIBFUZZER" "$SRC/test/src/fuzz-msg-parse.c" "${LIBINK[@]}"
fuzz_one link-server    "$INK" "$SRC/mayhem/harnesses/fuzz_link_server.c" "${LIBINK[@]}"
fuzz_one link-attach    "$INK" "$SRC/mayhem/harnesses/fuzz_link_attach.c" "${LIBINK[@]}"
fuzz_one link-client    "$INK" "$SRC/mayhem/harnesses/fuzz_link_client.c" "${LIBINK[@]}"

# 3) keventd (uevent parser, udev rules parser).  keventd has no library, so its sources are
#    compiled as objects with main() renamed, the same flags keventd's Makefile.am uses.
#    configure --enable-dbus defines HAVE_DBUS, so keventd also links its D-Bus glue + libink.
KEV_SRCS="keventd/keventd.c keventd/uevent.c keventd/udevdb.c keventd/sysfs.c keventd/rules.c keventd/builtin.c keventd/dbus.c src/util.c $(cd "$SRC" && echo libink/*.c)"
KEV_OBJS=()
for s in $KEV_SRCS; do
	o="$B/kev-fuzz/$(echo "$s" | tr / _).o"
	# shellcheck disable=SC2086
	$CC $SAN $COV $CPP_COMMON -I"$SRC/keventd" -I"$SRC/libink" $PKG_CFLAGS -std=gnu99 -Dmain=keventd_main \
		-c "$SRC/$s" -o "$o"
	KEV_OBJS+=("$o")
done
for t in uevent:fuzz_uevent.c udev-rules:fuzz_udev_rules.c; do
	name="${t%%:*}"; h="${t#*:}"
	# shellcheck disable=SC2086
	$CC $SAN $CPP_COMMON -I"$SRC/keventd" $PKG_CFLAGS $LIB_FUZZING_ENGINE \
		"$SRC/mayhem/harnesses/$h" "${KEV_OBJS[@]}" "$B/lsan_off.o" $PKG_LIBS $BLKID_LIBS \
		-o "$OUT/$name"
	# shellcheck disable=SC2086
	$CC $SAN $CPP_COMMON -I"$SRC/keventd" $PKG_CFLAGS \
		"$SRC/mayhem/harnesses/$h" "${KEV_OBJS[@]}" "$B/standalone_main.o" "$B/lsan_off.o" \
		$PKG_LIBS $BLKID_LIBS -o "$OUT/$name-standalone"
done

# 3b) finit .conf parser.  finit is one program, so its sources (src/Makefile.am finit_SOURCES,
#     with the DBUS + LOGROTATE parts configure enabled) are compiled with main() renamed and
#     linked with the harness; plugins stay out (they are loaded at runtime, not linked).
FINIT_SRCS="api.c cgroup.c client.c clone3.c cond.c cond-w.c conf.c legacy.c devmon.c exec.c finit.c
	shutdown.c stty.c helpers.c initramfs.c iwatch.c log.c mdadm.c mount.c pid.c plugin.c runparts.c
	schedule.c service.c sig.c sm.c svc.c tty.c util.c utmp-api.c dbus.c logrotate.c"
CONF_PKG_CFLAGS="$(pkg-config --cflags libite libuev libconfuse)"
CONF_PKG_LIBS="$(pkg-config --libs libite libuev libconfuse)"
mkdir -p "$B/finit-fuzz"
FINIT_OBJS=()
for s in $FINIT_SRCS; do
	o="$B/finit-fuzz/$s.o"
	# shellcheck disable=SC2086
	$CC $SAN $COV $CPP_COMMON -DENABLE_STATIC -D__FINIT__ -I"$SRC/libink" $CONF_PKG_CFLAGS -std=gnu99 \
		-Dmain=finit_main -c "$SRC/src/$s" -o "$o"
	FINIT_OBJS+=("$o")
done
for s in "${LIBINK[@]}"; do
	o="$B/finit-fuzz/libink_$(basename "$s").o"
	# shellcheck disable=SC2086
	$CC $SAN $COV $INK -c "$s" -o "$o"
	FINIT_OBJS+=("$o")
done
# shellcheck disable=SC2086
$CC $SAN $CPP_COMMON $CONF_PKG_CFLAGS $LIB_FUZZING_ENGINE "$SRC/mayhem/harnesses/fuzz_finit_conf.c" \
	"${FINIT_OBJS[@]}" "$B/lsan_off.o" $CONF_PKG_LIBS -ldl -lpthread -o "$OUT/finit-conf"
# shellcheck disable=SC2086
$CC $SAN $CPP_COMMON $CONF_PKG_CFLAGS "$SRC/mayhem/harnesses/fuzz_finit_conf.c" \
	"${FINIT_OBJS[@]}" "$B/standalone_main.o" "$B/lsan_off.o" $CONF_PKG_LIBS -ldl -lpthread \
	-o "$OUT/finit-conf-standalone"

# 4) tmpfiles CLI as a file-input target (tmpfiles --dry-run ... CONFIGFILE), sanitized and
#    SanCov-instrumented so Mayhem sees edges.  --dry-run only prints what it would do.
# shellcheck disable=SC2086
$CC $SAN $COV $CPP_COMMON $PKG_CFLAGS -std=gnu99 -DENABLE_STATIC \
	"$SRC/src/tmpfiles.c" "$SRC/src/util.c" "$B/lsan_off.o" $PKG_LIBS -o "$OUT/tmpfiles"

# 5) Functional oracle, NORMAL flags (no sanitizers): libink known-answer round trip,
#    upstream's own __msg_parse contract sweep, and tmpfiles --dry-run.
# shellcheck disable=SC2086
$CC -O2 $COVERAGE_FLAGS $INK -o "$T/link_selftest" "$SRC/mayhem/harnesses/link_selftest.c" \
	"${LIBINK[@]}" -lpthread
# shellcheck disable=SC2086
$CC -O2 $COVERAGE_FLAGS $INK -o "$T/fuzz-msg-parse" "$SRC/test/src/fuzz-msg-parse.c" "${LIBINK[@]}"
# shellcheck disable=SC2086
$CC -O2 $COVERAGE_FLAGS $CPP_COMMON $PKG_CFLAGS -std=gnu99 -DENABLE_STATIC \
	-o "$T/tmpfiles" "$SRC/src/tmpfiles.c" "$SRC/src/util.c" $PKG_LIBS

# 5b) Known-answer oracles for the .conf parser and keventd (uevent + udev rules), linked
#     against the same upstream sources as finit-conf / uevent / udev-rules, NORMAL flags.
mkdir -p "$T/kev-obj" "$T/finit-obj"
KEV_TOBJS=()
for s in $KEV_SRCS; do
	o="$T/kev-obj/$(echo "$s" | tr / _).o"
	# shellcheck disable=SC2086
	$CC -O2 $COVERAGE_FLAGS $CPP_COMMON -I"$SRC/keventd" -I"$SRC/libink" $PKG_CFLAGS -std=gnu99 \
		-Dmain=keventd_main -c "$SRC/$s" -o "$o"
	KEV_TOBJS+=("$o")
done
# shellcheck disable=SC2086
$CC -O2 $COVERAGE_FLAGS $CPP_COMMON -I"$SRC/keventd" $PKG_CFLAGS -o "$T/kev_oracle" \
	"$SRC/mayhem/harnesses/kev_oracle.c" "${KEV_TOBJS[@]}" $PKG_LIBS $BLKID_LIBS
FINIT_TOBJS=()
for s in $FINIT_SRCS; do
	o="$T/finit-obj/$s.o"
	# shellcheck disable=SC2086
	$CC -O2 $COVERAGE_FLAGS $CPP_COMMON -DENABLE_STATIC -D__FINIT__ -I"$SRC/libink" $CONF_PKG_CFLAGS \
		-std=gnu99 -Dmain=finit_main -c "$SRC/src/$s" -o "$o"
	FINIT_TOBJS+=("$o")
done
for s in "${LIBINK[@]}"; do
	o="$T/finit-obj/libink_$(basename "$s").o"
	# shellcheck disable=SC2086
	$CC -O2 $COVERAGE_FLAGS $INK -c "$s" -o "$o"
	FINIT_TOBJS+=("$o")
done
# shellcheck disable=SC2086
$CC -O2 $COVERAGE_FLAGS $CPP_COMMON $CONF_PKG_CFLAGS -o "$T/conf_oracle" \
	"$SRC/mayhem/harnesses/conf_oracle.c" "${FINIT_TOBJS[@]}" $CONF_PKG_LIBS -ldl -lpthread

ls -l "$OUT"
