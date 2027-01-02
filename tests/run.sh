#!/usr/bin/env bash
# Regression tests for Moriarty. Designed to run as root inside a container.
set -euo pipefail

PROG_DIR=$(cd -- "$(dirname -- "$0")/.." && pwd)
PASS=0
FAIL=0
CHECK_REPORTS=()

WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/moriarty-tests.XXXXXX")
cleanup() {
  if ((${#CHECK_REPORTS[@]} > 0)); then
    rm -f -- "${CHECK_REPORTS[@]}"
  fi
  rm -rf -- "$WORK_DIR"
}
trap cleanup EXIT

pass() {
  printf 'PASS: %s\n' "$*"
  PASS=$((PASS + 1))
}
fail() {
  printf 'FAIL: %s\n' "$*" >&2
  FAIL=$((FAIL + 1))
}

assert_exit() {
  local expected=$1
  shift
  set +e
  "$@" >"$WORK_DIR/test.out" 2>&1
  local status=$?
  set -e
  if [[ "$status" -eq "$expected" ]]; then
    return 0
  fi
  printf 'unexpected exit %s, expected %s: %s\n' "$status" "$expected" "$*" >&2
  cat "$WORK_DIR/test.out" >&2
  return 1
}

run() {
  "$@"
}

run_root() {
  # SKIP when not root.
  [[ ${EUID:-$(id -u)} -eq 0 ]] || {
    log "SKIP (not root): $*"
    return 0
  }
  "$@"
}

log() { printf '%s\n' "$*"; }

# Every sysctl emitted by an apply profile must be accepted by restore policy.
if bash -c '
  source "$1/moriarty.sh"
  source "$1/lib/restore-policy.sh"
  candidate=$(mktemp); performance=$(mktemp)
  trap "rm -f -- \"$candidate\" \"$performance\"" EXIT
  for PROFILE in balanced strict; do
    build_sysctl_candidate "$candidate"
    while IFS= read -r line; do
      [[ "$line" =~ ^[[:space:]]*([a-zA-Z0-9_.]+)[[:space:]]*= ]] || continue
      restore_sysctl_key_allowed "${BASH_REMATCH[1]}" || exit 1
    done <"$candidate"
  done
  for PERFORMANCE in balanced bbr; do
    build_performance_candidate "$performance"
    while IFS= read -r line; do
      [[ "$line" =~ ^[[:space:]]*([a-zA-Z0-9_.]+)[[:space:]]*= ]] || continue
      restore_sysctl_key_allowed "${BASH_REMATCH[1]}" || exit 1
    done <"$performance"
  done
' _ "$PROG_DIR"; then
  pass 'restore policy covers every generated hardening and performance sysctl'
else
  fail 'restore policy covers every generated hardening and performance sysctl'
fi

# Malformed or shifted ss rows must remain visible, never be misclassified.
socket_bin="$WORK_DIR/socket-parser-bin"
mkdir -p "$socket_bin"
cat >"$socket_bin/ss" <<'MOCK'
#!/usr/bin/env bash
cat <<'SOCKETS'
tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:*
udp UNCONN 0 0 [::]:5353 [::]:*
tcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=42,fd=3))
tcp LISTEN 0 128 127.0.0.1:9090 0.0.0.0:* users:(("alpha",pid=11,fd=3)) users:(("beta",pid=22,fd=4))
tcp 0 128 192.0.2.4:443 0.0.0.0:*
tcp LISTEN 0 128
SOCKETS
MOCK
chmod +x "$socket_bin/ss"
if PATH="$socket_bin:$PATH" bash -c 'source "$1/lib/network-audit.sh"; IFS=$(printf "\\n\\t"); network_audit_sockets' _ "$PROG_DIR" >"$WORK_DIR/socket-parser.out" 2>&1 &&
  grep -q '\[LOOPBACK\].*127.0.0.1:22' "$WORK_DIR/socket-parser.out" &&
  grep -q '\[WILDCARD\].*\[::\]:5353' "$WORK_DIR/socket-parser.out" &&
  grep -q '\[WILDCARD\].*0.0.0.0:80.*nginx' "$WORK_DIR/socket-parser.out" &&
  grep -Fq 'users:(("alpha",pid=11,fd=3)) users:(("beta",pid=22,fd=4))' \
    "$WORK_DIR/socket-parser.out" &&
  [[ $(grep -c '\[unparsed\]' "$WORK_DIR/socket-parser.out") -eq 2 ]]; then
  pass 'socket audit parses valid TCP/UDP rows and preserves malformed rows as unparsed'
else
  fail 'socket audit parses valid TCP/UDP rows and preserves malformed rows as unparsed'
  cat "$WORK_DIR/socket-parser.out" >&2
fi

# Both scripts source one restore-policy file; exercise each shared allowlist.
if bash -c '
  source "$1/lib/restore-policy.sh"
  restore_sysctl_key_allowed kernel.kptr_restrict &&
    ! restore_sysctl_key_allowed kernel.randomize_va_space &&
    restore_networkmanager_identity_field_allowed connection.stable-id &&
    ! restore_networkmanager_identity_field_allowed connection.autoconnect &&
    restore_systemd_unit_allowed dnscrypt-proxy.service &&
    ! restore_systemd_unit_allowed sshd.service &&
    allowed_path /etc/resolv.conf &&
    allowed_path /etc/ufw/before.rules &&
    allowed_path /etc/ufw/after6.rules &&
    ! allowed_path /etc/ssh/sshd_config
' _ "$PROG_DIR"; then
  pass 'shared restore policy accepts managed values and rejects unknown values'
else
  fail 'shared restore policy accepts managed values and rejects unknown values'
fi

# Backup creation must reject unmanaged paths before creating a manifest entry.
if assert_exit 1 bash -c 'source "$1/moriarty.sh"; DRY_RUN=1; backup_path /etc/ssh/sshd_config' _ "$PROG_DIR"; then
  pass 'backup_path rejects unmanaged paths before creating a backup'
else
  fail 'backup_path rejects unmanaged paths before creating a backup'
fi

# Apply and restore entry points must report the same release version.
apply_version=$("$PROG_DIR/moriarty.sh" --version | awk '{print $2}')
restore_version=$("$PROG_DIR/moriarty-restore.sh" --version | awk '{print $2}')
if [[ "$apply_version" == "$restore_version" ]]; then
  pass 'apply and restore script versions stay synchronized'
else
  fail "apply and restore versions differ ($apply_version vs $restore_version)"
fi

# Basic CLI behavior (root not required).
assert_exit 0 "$PROG_DIR/moriarty.sh" --help
pass 'help exits 0'
assert_exit 0 "$PROG_DIR/moriarty.sh" --version
pass 'version exits 0'
assert_exit 0 "$PROG_DIR/moriarty.sh" --dry-run
pass 'dry-run exits 0'
assert_exit 1 "$PROG_DIR/moriarty.sh" --bogus-option
pass 'unknown option exits 1'

# Read-only network audit classifies socket bind addresses and inspects firewall/DNS state.
audit_bin="$WORK_DIR/network-audit-bin"
audit_root="$WORK_DIR/network-audit-root"
mkdir -p "$audit_bin" "$audit_root/etc"
cat >"$audit_root/etc/resolv.conf" <<'RESOLV'
nameserver 127.0.0.1
options edns0
RESOLV
cat >"$audit_bin/ss" <<'MOCK'
#!/usr/bin/env bash
[[ "$*" == '-H -lntup' ]] || exit 2
cat <<'SOCKETS'
tcp LISTEN 0 4096 127.0.0.1:631 0.0.0.0:* users:(("cupsd",pid=100,fd=7))
tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=20,fd=3))
tcp LISTEN 0 128 [::]:80 [::]:* users:(("nginx",pid=30,fd=3))
udp UNCONN 0 0 192.0.2.10:5353 0.0.0.0:* users:(("avahi",pid=40,fd=5))
SOCKETS
MOCK
cat >"$audit_bin/ufw" <<'MOCK'
#!/usr/bin/env bash
printf 'Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing)\n'
MOCK
cat >"$audit_bin/firewall-cmd" <<'MOCK'
#!/usr/bin/env bash
printf 'not running\n' >&2
exit 252
MOCK
cat >"$audit_bin/nft" <<'MOCK'
#!/usr/bin/env bash
cat <<'RULESET'
table inet filter {
  chain input {
    type filter hook input priority filter; policy drop;
  }
}
RULESET
MOCK
cat >"$audit_bin/iptables-save" <<'MOCK'
#!/usr/bin/env bash
printf '*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\nCOMMIT\n'
MOCK
cat >"$audit_bin/ip6tables-save" <<'MOCK'
#!/usr/bin/env bash
printf '*filter\n:INPUT DROP [0:0]\nCOMMIT\n'
MOCK
cat >"$audit_bin/resolvectl" <<'MOCK'
#!/usr/bin/env bash
printf 'Global: 127.0.0.1\nLink 2 (enp1s0): 192.0.2.1\n'
MOCK
chmod +x "$audit_bin/"*
if MORIARTY_ROOT="$audit_root" PATH="$audit_bin:$PATH" "$PROG_DIR/moriarty.sh" --audit-network >"$WORK_DIR/network-audit.out" 2>&1; then
  if grep -q '\[LOOPBACK\].*127.0.0.1:631' "$WORK_DIR/network-audit.out" &&
    grep -q '\[WILDCARD\].*0.0.0.0:22' "$WORK_DIR/network-audit.out" &&
    grep -q '\[WILDCARD\].*\[::\]:80' "$WORK_DIR/network-audit.out" &&
    grep -q '\[BOUND\].*192.0.2.10:5353' "$WORK_DIR/network-audit.out" &&
    grep -q 'UFW: active' "$WORK_DIR/network-audit.out" &&
    grep -q 'base chains with input/forward/output hooks: 1' "$WORK_DIR/network-audit.out" &&
    grep -q 'iptables IPv4: INPUT policy=ACCEPT; INPUT rules=1' "$WORK_DIR/network-audit.out" &&
    grep -q 'iptables IPv6: INPUT policy=DROP; INPUT rules=0' "$WORK_DIR/network-audit.out" &&
    grep -q 'nameserver: 127.0.0.1' "$WORK_DIR/network-audit.out" &&
    grep -q 'not proof of Internet reachability' "$WORK_DIR/network-audit.out"; then
    pass 'network audit classifies binds and reports firewall/resolver state without claiming Internet reachability'
  else
    fail 'network audit classifies binds and reports firewall/resolver state without claiming Internet reachability'
    cat "$WORK_DIR/network-audit.out" >&2
  fi
else
  fail 'network audit runs without root and does not modify host state'
  cat "$WORK_DIR/network-audit.out" >&2
fi

# Explicitly verify IPv6 wildcard and address-with-zone parsing.
if [[ "$(bash -c 'source "$1/lib/network-audit.sh"; network_audit_scope "[::]:80"' _ "$PROG_DIR")" == wildcard ]] &&
  [[ "$(bash -c 'source "$1/lib/network-audit.sh"; network_audit_scope "[fe80::1%eth0]:22"' _ "$PROG_DIR")" == bound ]]; then
  pass 'network audit classifies bracketed IPv6 wildcard and scoped addresses'
else
  fail 'network audit classifies bracketed IPv6 wildcard and scoped addresses'
fi

# Security audit reports vendor-specific microcode context without claiming early loading.
security_bin="$WORK_DIR/security-audit-bin"
security_root="$WORK_DIR/security-audit-root"
mkdir -p "$security_bin" "$security_root/proc"
cat >"$security_root/proc/cpuinfo" <<'CPUINFO'
vendor_id : GenuineIntel
model name : Intel(R) Xeon(R) CPU
microcode : 0x2f
CPUINFO
cat >"$security_bin/pacman" <<'MOCK'
#!/usr/bin/env bash
[[ "$1" == -Q ]] || exit 2
case "$2" in
  intel-ucode) printf 'intel-ucode 20261115-1\n' ;;
  *) exit 1 ;;
esac
MOCK
cat >"$security_bin/timeout" <<'MOCK'
#!/usr/bin/env bash
while [[ "$1" == -* ]]; do shift; done
shift
exec "$@"
MOCK
cat >"$security_bin/arch-audit" <<'MOCK'
#!/usr/bin/env bash
printf 'openssl CVE-2026-0001 (medium)\n'
exit 1
MOCK
cat >"$security_bin/journalctl" <<'MOCK'
#!/usr/bin/env bash
[[ "$*" == "-k -b --no-pager --grep=microcode:" ]] || exit 2
printf 'kernel: microcode: Current revision: 0x2f\n'
printf 'kernel: microcode: Updated early from: 0x1d\n'
MOCK
chmod +x "$security_bin/"*
if MORIARTY_ROOT="$security_root" PATH="$security_bin:$PATH" "$PROG_DIR/moriarty.sh" --audit-security >"$WORK_DIR/security-audit.out" 2>&1; then
  if grep -q 'vendor: GenuineIntel' "$WORK_DIR/security-audit.out" &&
    grep -q 'intel-ucode .*20261115' "$WORK_DIR/security-audit.out" &&
    grep -q 'Early initramfs loading is not inferred' "$WORK_DIR/security-audit.out" &&
    grep -q 'early-load log evidence (current boot)' "$WORK_DIR/security-audit.out" &&
    grep -q '\[reported\] kernel log contains an early microcode update' "$WORK_DIR/security-audit.out" &&
    grep -q 'openssl CVE-2026-0001' "$WORK_DIR/security-audit.out" &&
    grep -q 'does not reinterpret its exit code' "$WORK_DIR/security-audit.out"; then
    pass 'security audit checks CPU vendor package and displays Arch advisory output conservatively'
  else
    fail 'security audit checks CPU vendor package and displays Arch advisory output conservatively'
    cat "$WORK_DIR/security-audit.out" >&2
  fi
else
  fail 'security audit is read-only and tolerates arch-audit advisory exit status'
  cat "$WORK_DIR/security-audit.out" >&2
fi

if assert_exit 1 "$PROG_DIR/moriarty.sh" --audit-network --audit-security; then
  pass 'network and security audits reject ambiguous combined mode'
else
  fail 'network and security audits reject ambiguous combined mode'
fi

# Read-only time audit validates Chrony/NTS status from chronyc without changing state.
time_bin="$WORK_DIR/time-audit-bin"
mkdir -p "$time_bin"
cat >"$time_bin/systemctl" <<'MOCK'
#!/usr/bin/env bash
case "$*" in
  "is-active chronyd.service") printf 'active\n' ;;
  "is-active systemd-timesyncd.service") printf 'inactive\n'; exit 3 ;;
  *) exit 1 ;;
esac
MOCK
cat >"$time_bin/chronyc" <<'MOCK'
#!/usr/bin/env bash
case "$*" in
  "tracking") printf 'Reference ID : 192.0.2.1\nStratum : 3\n' ;;
  "-N sources") printf '^* time.cloudflare.com 2 6 377 21 -3us[ -4us] +/- 3ms\n' ;;
  "-n authdata")
    if [[ ${FAKE_NTS_BAD_ALGO:-0} == 1 ]]; then
      cat <<'AUTH'
Name/IP address             Mode KeyID Type KLen Last Atmp NAK Cook CLen
=========================================================================
time.cloudflare.com          NTS     1    0    0   -     0   0    0     0
sth1.nts.netnod.se            NTS     1    0    0   -     0   0    0     0
AUTH
    else
      cat <<'AUTH'
Name/IP address             Mode KeyID Type KLen Last Atmp NAK Cook CLen
=========================================================================
time.cloudflare.com          NTS     1   30  128  3m    0   0    8   100
sth1.nts.netnod.se            NTS     1   15  256  4m    0   0    8   100
AUTH
    fi
    ;;
  *) exit 2 ;;
esac
MOCK
chmod +x "$time_bin/"*
if PATH="$time_bin:$PATH" "$PROG_DIR/moriarty.sh" --audit-time >"$WORK_DIR/time-audit.out" 2>&1 &&
  grep -q 'chronyd: active' "$WORK_DIR/time-audit.out" &&
  grep -q 'systemd-timesyncd: inactive' "$WORK_DIR/time-audit.out" &&
  grep -q 'authenticated NTS sources: 2' "$WORK_DIR/time-audit.out" &&
  grep -q 'successful NTS key establishments: 2' "$WORK_DIR/time-audit.out"; then
  pass 'time audit reports active Chrony and authenticated NTS source state'
else
  fail 'time audit reports active Chrony and authenticated NTS source state'
  cat "$WORK_DIR/time-audit.out" >&2
fi
if FAKE_NTS_BAD_ALGO=1 PATH="$time_bin:$PATH" "$PROG_DIR/moriarty.sh" --audit-time >"$WORK_DIR/time-audit-invalid-auth.out" 2>&1 &&
  grep -q 'successful NTS key establishments: 0' "$WORK_DIR/time-audit-invalid-auth.out"; then
  pass 'time audit rejects NTS rows with missing AEAD algorithm or key length'
else
  fail 'time audit rejects NTS rows with missing AEAD algorithm or key length'
  cat "$WORK_DIR/time-audit-invalid-auth.out" >&2
fi

# Read-only fingerprint audit reports network-stack inputs without changing them.
fingerprint_bin="$WORK_DIR/fingerprint-audit-bin"
mkdir -p "$fingerprint_bin"
cat >"$fingerprint_bin/sysctl" <<'MOCK'
#!/usr/bin/env bash
[[ "$1" == -n ]] || exit 2
case "$2" in
  net.ipv4.ip_default_ttl) printf '64\n' ;;
  net.ipv6.conf.default.hop_limit) printf '64\n' ;;
  net.ipv4.tcp_timestamps) printf '1\n' ;;
  net.ipv4.tcp_window_scaling) printf '1\n' ;;
  net.ipv4.tcp_sack) printf '1\n' ;;
  net.ipv4.tcp_ecn) printf '2\n' ;;
  net.ipv4.tcp_fastopen) printf '1\n' ;;
  net.ipv4.tcp_congestion_control) printf 'cubic\n' ;;
  net.core.default_qdisc) printf 'fq_codel\n' ;;
  *) exit 1 ;;
esac
MOCK
cat >"$fingerprint_bin/timedatectl" <<'MOCK'
#!/usr/bin/env bash
[[ "$*" == "show -p Timezone --value" ]] || exit 2
printf 'America/New_York\n'
MOCK
chmod +x "$fingerprint_bin/"*
if LANG=en_US.UTF-8 PATH="$fingerprint_bin:$PATH" "$PROG_DIR/moriarty.sh" --audit-fingerprint >"$WORK_DIR/fingerprint-audit.out" 2>&1 &&
  grep -q 'net.ipv4.ip_default_ttl=64' "$WORK_DIR/fingerprint-audit.out" &&
  grep -q 'net.ipv4.tcp_timestamps=1' "$WORK_DIR/fingerprint-audit.out" &&
  grep -q 'net.core.default_qdisc=fq_codel' "$WORK_DIR/fingerprint-audit.out" &&
  grep -q 'America/New_York' "$WORK_DIR/fingerprint-audit.out" &&
  grep -q 'not a complete packet signature or a uniqueness score' "$WORK_DIR/fingerprint-audit.out"; then
  pass 'fingerprint audit inventories host TCP/IP surfaces without altering them or overclaiming browser results'
else
  fail 'fingerprint audit inventories host TCP/IP surfaces without altering them or overclaiming browser results'
  cat "$WORK_DIR/fingerprint-audit.out" >&2
fi

if assert_exit 1 "$PROG_DIR/moriarty.sh" --audit-time --audit-fingerprint; then
  pass 'time and fingerprint audits reject multiple audit modes'
else
  fail 'time and fingerprint audits reject multiple audit modes'
fi

# Chrony candidate generation preserves local settings and replaces one managed block.
chrony_bin="$WORK_DIR/chrony-test-bin"
chrony_source="$WORK_DIR/chrony-source.conf"
chrony_one="$WORK_DIR/chrony-one.conf"
chrony_two="$WORK_DIR/chrony-two.conf"
mkdir -p "$chrony_bin"
cat >"$chrony_source" <<'CHRONY'
pool 2.arch.pool.ntp.org iburst
makestep 1.0 3
CHRONY
cat >"$chrony_bin/chronyd" <<'MOCK'
#!/usr/bin/env bash
[[ "$1" == -p && "$2" == -f && -f "$3" ]] || exit 2
grep -q '^authselectmode require$' "$3"
grep -q '^server time.cloudflare.com iburst nts$' "$3"
MOCK
chmod +x "$chrony_bin/chronyd"
if PATH="$chrony_bin:$PATH" bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  build_chrony_candidate "$2" "$3"
  build_chrony_candidate "$4" "$2"
' _ "$PROG_DIR" "$chrony_one" "$chrony_source" "$chrony_two" &&
  grep -q '^pool 2.arch.pool.ntp.org iburst$' "$chrony_one" &&
  [[ $(grep -c '^# BEGIN MORIARTY NTS$' "$chrony_two") -eq 1 ]] &&
  [[ $(grep -c '^# END MORIARTY NTS$' "$chrony_two") -eq 1 ]] &&
  [[ $(grep -c '^server .* nts$' "$chrony_two") -eq 4 ]]; then
  pass 'Chrony candidate preserves local directives and replaces exactly one NTS block'
else
  fail 'Chrony candidate preserves local directives and replaces exactly one NTS block'
fi

cat >"$chrony_source" <<'CHRONY'
pool 2.arch.pool.ntp.org iburst
# BEGIN MORIARTY NTS
server broken
CHRONY
if assert_exit 1 bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  build_chrony_candidate "$2" "$3"
' _ "$PROG_DIR" "$chrony_one" "$chrony_source"; then
  pass 'Chrony candidate rejects malformed managed markers'
else
  fail 'Chrony candidate rejects malformed managed markers'
fi

# UFW defaults candidate only enables IPv6 and rejects duplicate IPV6 keys.
ufw_source="$WORK_DIR/ufw-defaults.conf"
ufw_candidate="$WORK_DIR/ufw-defaults-candidate.conf"
cat >"$ufw_source" <<'UFW'
# user settings
IPV6=no
DEFAULT_INPUT_POLICY="DROP"
UFW
if bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  build_ufw_defaults_candidate "$2" "$3"
' _ "$PROG_DIR" "$ufw_candidate" "$ufw_source" &&
  grep -q '^IPV6=yes$' "$ufw_candidate" &&
  grep -q '^DEFAULT_INPUT_POLICY="DROP"$' "$ufw_candidate" &&
  ! grep -q '^IPV6=no$' "$ufw_candidate"; then
  pass 'UFW defaults candidate preserves other defaults while enabling IPv6'
else
  fail 'UFW defaults candidate preserves other defaults while enabling IPv6'
fi
printf 'IPV6=no\nIPV6=yes\n' >"$ufw_source"
if assert_exit 1 bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  build_ufw_defaults_candidate "$2" "$3"
' _ "$PROG_DIR" "$ufw_candidate" "$ufw_source"; then
  pass 'UFW defaults candidate rejects duplicate IPV6 settings'
else
  fail 'UFW defaults candidate rejects duplicate IPV6 settings'
fi

# The builders' default sources must honor MORIARTY_ROOT via hostpath, or
# their preflight logic cannot be exercised against an isolated root.
chrony_isolated_root="$WORK_DIR/chrony-isolated-root"
mkdir -p "$chrony_isolated_root/etc"
cat >"$chrony_isolated_root/etc/chrony.conf" <<'CHRONY'
pool fixture-isolated.example iburst
CHRONY
if PATH="$chrony_bin:$PATH" bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  ROOT_PREFIX="$2"
  build_chrony_candidate "$3"
' _ "$PROG_DIR" "$chrony_isolated_root" "$chrony_one" &&
  grep -q '^pool fixture-isolated.example iburst$' "$chrony_one"; then
  pass 'Chrony candidate builder reads its default source through MORIARTY_ROOT'
else
  fail 'Chrony candidate builder reads its default source through MORIARTY_ROOT'
fi

ufw_isolated_root="$WORK_DIR/ufw-isolated-root"
mkdir -p "$ufw_isolated_root/etc/default"
cat >"$ufw_isolated_root/etc/default/ufw" <<'UFW'
IPV6=no
DEFAULT_INPUT_POLICY="DROP"
UFW
if bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  ROOT_PREFIX="$2"
  build_ufw_defaults_candidate "$3"
' _ "$PROG_DIR" "$ufw_isolated_root" "$ufw_candidate" &&
  grep -q '^IPV6=yes$' "$ufw_candidate" &&
  grep -q '^DEFAULT_INPUT_POLICY="DROP"$' "$ufw_candidate"; then
  pass 'UFW defaults builder reads its default source through MORIARTY_ROOT'
else
  fail 'UFW defaults builder reads its default source through MORIARTY_ROOT'
fi

# Chrony NTS verification in --check mode must read the managed config from
# the isolated root, not from the host /etc.
chrony_verify_bin="$WORK_DIR/chrony-verify-bin"
chrony_verify_root="$WORK_DIR/chrony-verify-root"
mkdir -p "$chrony_verify_bin" "$chrony_verify_root/etc"
cat >"$chrony_verify_bin/systemctl" <<'MOCK'
#!/usr/bin/env bash
[[ "$*" == 'is-active --quiet chronyd.service' ]] && exit 0
exit 3
MOCK
cat >"$chrony_verify_bin/chronyc" <<'MOCK'
#!/usr/bin/env bash
printf '%s\n' 'hdr1' 'hdr2' 'x NTS 1234 1 32 0.001 0.000'
MOCK
chmod +x "$chrony_verify_bin/systemctl" "$chrony_verify_bin/chronyc"
cat >"$chrony_verify_root/etc/chrony.conf" <<'CHRONY'
authselectmode require
server time.cloudflare.com iburst nts
CHRONY
if PATH="$chrony_verify_bin:$PATH" bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  ROOT_PREFIX="$2"
  REPORT_FILE="$3"
  verify_chrony_nts
' _ "$PROG_DIR" "$chrony_verify_root" "$WORK_DIR/chrony-verify-report.txt" &&
  grep -q 'chronyd.service is active with authselectmode require' "$WORK_DIR/chrony-verify-report.txt"; then
  pass 'Chrony NTS verification reads its config through MORIARTY_ROOT'
else
  fail 'Chrony NTS verification reads its config through MORIARTY_ROOT'
fi

# The Avahi/UFW setters must honor DRY_RUN before creating any temporary
# file in the managed directory or replacing the managed file.
dry_setters_root="$WORK_DIR/dry-run-setters-root"
mkdir -p "$dry_setters_root/etc/avahi" "$dry_setters_root/etc/ufw"
printf '[server]\n[publish]\ndisable-publishing=no\n' \
  >"$dry_setters_root/etc/avahi/avahi-daemon.conf"
printf 'net.ipv4.conf.all.rp_filter=1\n' >"$dry_setters_root/etc/ufw/sysctl.conf"
if bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  ROOT_PREFIX="$2"
  DRY_RUN=1
  set_avahi_publishing_off
  set_ufw_sysctl net.ipv4.conf.all.rp_filter 2
' _ "$PROG_DIR" "$dry_setters_root" >"$WORK_DIR/dry-run-setters.out" 2>&1 &&
  grep -Fq '[dry-run] would update' "$WORK_DIR/dry-run-setters.out" &&
  grep -Fq '[dry-run] would set net.ipv4.conf.all.rp_filter=2' \
    "$WORK_DIR/dry-run-setters.out" &&
  grep -q '^disable-publishing=no$' "$dry_setters_root/etc/avahi/avahi-daemon.conf" &&
  grep -q '^net.ipv4.conf.all.rp_filter=1$' "$dry_setters_root/etc/ufw/sysctl.conf" &&
  [[ -z "$(find "$dry_setters_root/etc" -name '*.moriarty.*' -print -quit)" ]]; then
  pass 'Avahi and UFW sysctl setters honor dry-run without touching files'
else
  fail 'Avahi and UFW sysctl setters honor dry-run without touching files'
  cat "$WORK_DIR/dry-run-setters.out" >&2
fi

# Write helpers must refuse to run under a test root instead of ever
# touching the real managed paths.
if bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  ROOT_PREFIX=/isolated-root
  write_file /etc/resolv.conf </dev/null
' _ "$PROG_DIR" >"$WORK_DIR/write-root-guard.out" 2>&1; then
  fail 'write_file refuses to run while MORIARTY_ROOT is set'
else
  if grep -Fq 'refusing to write managed files while MORIARTY_ROOT is set' \
    "$WORK_DIR/write-root-guard.out"; then
    pass 'write_file refuses to run while MORIARTY_ROOT is set'
  else
    fail 'write_file refuses to run while MORIARTY_ROOT is set'
    cat "$WORK_DIR/write-root-guard.out" >&2
  fi
fi

# nmcli failures must keep the native NetworkManager error in the report.
nmcli_error_bin="$WORK_DIR/nmcli-error-bin"
nmcli_error_backup="$WORK_DIR/nmcli-error-backup"
mkdir -p "$nmcli_error_bin" "$nmcli_error_backup"
cat >"$nmcli_error_bin/nmcli" <<'MOCK'
#!/usr/bin/env bash
if [[ "${1:-}" == connection && "${2:-}" == modify ]]; then
  printf 'Error: profile is locked by another client\n' >&2
  exit 4
fi
if [[ "${1:-}" == '-g' ]]; then
  printf '802-3-ethernet\n'
  exit 0
fi
exit 0
MOCK
chmod +x "$nmcli_error_bin/nmcli"
printf '%s|||||||\n' '11111111-1111-1111-1111-111111111111' \
  >"$nmcli_error_backup/networkmanager-profiles.tsv"
: >"$nmcli_error_backup/report.txt"
if PATH="$nmcli_error_bin:$PATH" bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  BACKUP_DIR="$2"
  REPORT_FILE="$2/report.txt"
  modify_networkmanager_profiles
' _ "$PROG_DIR" "$nmcli_error_backup" \
  >/dev/null 2>&1 &&
  grep -Fq 'Error: profile is locked by another client' \
    "$nmcli_error_backup/report.txt"; then
  pass 'nmcli modify failures record the native error in the report'
else
  fail 'nmcli modify failures record the native error in the report'
  cat "$nmcli_error_backup/report.txt" >&2
fi

# The BPF lock helper must name the external drop-ins pinning 1 (across the
# sysctl.d directories) and exclude Moriarty's own file.
bpf_root="$WORK_DIR/bpf-dropins-root"
mkdir -p "$bpf_root/etc/sysctl.d" "$bpf_root/run/sysctl.d" \
  "$bpf_root/usr/lib/sysctl.d"
printf 'kernel.unprivileged_bpf_disabled = 1 # local hardening\n' \
  >"$bpf_root/etc/sysctl.d/50-hardening.conf"
printf 'kernel.unprivileged_bpf_disabled=1\n' \
  >"$bpf_root/usr/lib/sysctl.d/10-default.conf"
printf 'kernel.unprivileged_bpf_disabled = 2\n' \
  >"$bpf_root/etc/sysctl.d/99-moriarty-hardening.conf"
printf 'kernel.unprivileged_bpf_disabled = 1\n' \
  >"$bpf_root/run/sysctl.d/99-moriarty-hardening.conf"
bpf_summary=$(bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  ROOT_PREFIX="$2"
  bpf_lock_dropin_summary
' _ "$PROG_DIR" "$bpf_root")
if [[ "$bpf_summary" == *"$bpf_root/etc/sysctl.d/50-hardening.conf"* &&
  "$bpf_summary" == *"$bpf_root/usr/lib/sysctl.d/10-default.conf"* &&
  "$bpf_summary" != *"99-moriarty-hardening.conf"* ]]; then
  pass 'BPF lock helper names external drop-ins pinning one'
else
  fail 'BPF lock helper names external drop-ins pinning one'
  printf '%s\n' "$bpf_summary" >&2
fi

# Loopback DNS tokens may carry a zone identifier or port/bracket dressing
# from resolvectl output; only the bare address decides.
if bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  dns_is_loopback "::1%lo" &&
    dns_is_loopback "[::1%lo]:53" &&
    dns_is_loopback "127.0.0.1" &&
    ! dns_is_loopback "fe80::1%eth0" &&
    ! dns_is_loopback "fe80::1"
' _ "$PROG_DIR"; then
  pass 'loopback DNS check ignores zone identifiers'
else
  fail 'loopback DNS check ignores zone identifiers'
fi

# Firewall preflight accepts an empty baseline but refuses externally-managed rules.
firewall_bin="$WORK_DIR/firewall-preflight-bin"
mkdir -p "$firewall_bin"
cat >"$firewall_bin/ufw" <<'MOCK'
#!/usr/bin/env bash
case "$*" in
  "show added")
    printf "Added user rules (see 'ufw status' for running firewall):\n"
    if [[ ${FAKE_UFW_RULES:-0} == 1 ]]; then
      printf 'ufw allow 2222/tcp\n'
    fi
    ;;
  *) exit 2 ;;
esac
MOCK
cat >"$firewall_bin/nft" <<'MOCK'
#!/usr/bin/env bash
[[ "$*" == "list ruleset" ]] || exit 2
if [[ $FAKE_NFT_RULES == 1 ]]; then
  printf 'table inet filter { chain input { type filter hook input priority 0; policy drop; } }\n'
fi
MOCK
cat >"$firewall_bin/iptables-save" <<'MOCK'
#!/usr/bin/env bash
printf '*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n'
if [[ $FAKE_IPTABLES_RULES == 1 ]]; then
  printf '*filter\n-A INPUT -p tcp --dport 2222 -j ACCEPT\nCOMMIT\n'
fi
MOCK
cat >"$firewall_bin/ip6tables-save" <<'MOCK'
#!/usr/bin/env bash
printf '*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n'
MOCK
chmod +x "$firewall_bin/"*
if PATH="$firewall_bin:$PATH" bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  FIREWALL_ALREADY_ACTIVE=0
  preflight_firewall_rules
' _ "$PROG_DIR"; then
  pass 'firewall preflight accepts an empty IPv4/IPv6 and nftables ruleset'
else
  fail 'firewall preflight accepts an empty IPv4/IPv6 and nftables ruleset'
fi
if FAKE_NFT_RULES=1 PATH="$firewall_bin:$PATH" assert_exit 1 bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  FIREWALL_ALREADY_ACTIVE=0
  preflight_firewall_rules
' _ "$PROG_DIR"; then
  pass 'firewall preflight rejects a pre-existing nftables ruleset'
else
  fail 'firewall preflight rejects a pre-existing nftables ruleset'
fi
if FAKE_IPTABLES_RULES=1 PATH="$firewall_bin:$PATH" assert_exit 1 bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  FIREWALL_ALREADY_ACTIVE=0
  preflight_firewall_rules
' _ "$PROG_DIR"; then
  pass 'firewall preflight rejects pre-existing iptables rules'
else
  fail 'firewall preflight rejects pre-existing iptables rules'
fi
if FAKE_UFW_RULES=1 PATH="$firewall_bin:$PATH" assert_exit 1 bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  FIREWALL_ALREADY_ACTIVE=0
  preflight_firewall_rules
' _ "$PROG_DIR"; then
  pass 'firewall preflight rejects pre-existing UFW user rules'
else
  fail 'firewall preflight rejects pre-existing UFW user rules'
fi

# SSH protection refuses to enable UFW remotely without a source-scoped exception.
ssh_bin="$WORK_DIR/ssh-preflight-bin"
mkdir -p "$ssh_bin"
cat >"$ssh_bin/systemctl" <<'MOCK'
#!/usr/bin/env bash
case "$*" in
  "is-active sshd.service") printf 'active\n' ;;
  "is-enabled sshd.service") printf 'enabled\n' ;;
  "is-active sshd.socket"|"is-enabled sshd.socket") printf 'inactive\n'; exit 3 ;;
  *) printf 'inactive\n'; exit 3 ;;
esac
MOCK
cat >"$ssh_bin/ss" <<'MOCK'
#!/usr/bin/env bash
exit 0
MOCK
chmod +x "$ssh_bin/"*
if PATH="$ssh_bin:$PATH" bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  SSH_CONNECTION=""
  preflight_firewall_ssh
' _ "$PROG_DIR" >"$WORK_DIR/ssh-preflight.out" 2>&1; then
  fail 'SSH preflight refuses a remote firewall without SSH_CONNECTION'
elif grep -Fq 'refusing to risk a remote lockout' "$WORK_DIR/ssh-preflight.out" &&
  grep -Fq 'connected remotely, preserve SSH_CONNECTION through sudo' \
    "$WORK_DIR/ssh-preflight.out" &&
  grep -Fq 'on a local console, temporarily stop sshd.service/sshd.socket' \
    "$WORK_DIR/ssh-preflight.out"; then
  pass 'SSH preflight refuses a remote firewall without SSH_CONNECTION'
else
  fail 'SSH preflight refuses a remote firewall without SSH_CONNECTION'
  cat "$WORK_DIR/ssh-preflight.out" >&2
fi
if PATH="$ssh_bin:$PATH" bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  SSH_CONNECTION="192.0.2.55 53000 192.0.2.10 2222"
  preflight_firewall_ssh
  [[ "$SSH_PEER" == 192.0.2.55 && "$SSH_PORT" == 2222 ]]
' _ "$PROG_DIR"; then
  pass 'SSH preflight scopes its exception to the current peer and server port'
else
  fail 'SSH preflight scopes its exception to the current peer and server port'
fi
if PATH="$ssh_bin:$PATH" bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  SSH_CONNECTION="fe80::1%eth0 53000 fe80::2%eth0 2222"
  preflight_firewall_ssh
  [[ "$SSH_PEER" == fe80::1 && "$SSH_PORT" == 2222 ]]
' _ "$PROG_DIR"; then
  pass 'SSH preflight accepts an IPv6 link-local peer with a zone identifier'
else
  fail 'SSH preflight accepts an IPv6 link-local peer with a zone identifier'
fi

# Restore helper removes UFW rules only when the saved service state was inactive.
ufw_restore_bin="$WORK_DIR/ufw-restore-bin"
ufw_restore_dir="$WORK_DIR/ufw-restore-backup"
mkdir -p "$ufw_restore_bin" "$ufw_restore_dir"
printf 'ufw.service\tdisabled\tinactive\t\n' >"$ufw_restore_dir/systemd-units.tsv"
printf 'inactive\n' >"$ufw_restore_dir/ufw-state.tsv"
cat >"$ufw_restore_bin/ufw" <<'MOCK'
#!/usr/bin/env bash
case "$*" in
  "status") printf 'Status: active\n' ;;
  "--force disable") printf 'disable\n' >>"$UFw_RESTORE_LOG" ;;
  *) exit 2 ;;
esac
MOCK
chmod +x "$ufw_restore_bin/ufw"
if UFw_RESTORE_LOG="$WORK_DIR/ufw-restore.log" BACKUP_DIR="$ufw_restore_dir" DRY_RUN=0 PATH="$ufw_restore_bin:$PATH" bash -c '
  source "$1/lib/common.sh"
  RED= GREEN= YELLOW= RESET= BOLD=
  WARNINGS=0
  restore_ufw_firewall_state
' _ "$PROG_DIR" &&
  grep -q '^disable$' "$WORK_DIR/ufw-restore.log"; then
  pass 'restore helper disables UFW rules when the saved firewall was inactive'
else
  fail 'restore helper disables UFW rules when the saved firewall was inactive'
fi
if UFw_RESTORE_LOG="$WORK_DIR/ufw-dry-run.log" BACKUP_DIR="$ufw_restore_dir" DRY_RUN=1 PATH="$ufw_restore_bin:$PATH" bash -c '
  source "$1/lib/common.sh"
  RED= GREEN= YELLOW= RESET= BOLD=
  WARNINGS=0
  restore_ufw_firewall_state
' _ "$PROG_DIR" &&
  [[ ! -s "$WORK_DIR/ufw-dry-run.log" ]]; then
  pass 'restore dry-run leaves live UFW rules untouched'
else
  fail 'restore dry-run leaves live UFW rules untouched'
fi

# A manually enabled firewall can predate Moriarty even when ufw.service is inactive.
printf 'active\n' >"$ufw_restore_dir/ufw-state.tsv"
cat >"$ufw_restore_bin/systemctl" <<'MOCK'
#!/usr/bin/env bash
case "$*" in
  "is-enabled ufw.service") printf 'disabled\n' ;;
  *) printf '%s\n' "$*" >>"$UFw_RESTORE_SYSTEMD_LOG" ;;
esac
MOCK
chmod +x "$ufw_restore_bin/systemctl"
if UFw_RESTORE_LOG="$WORK_DIR/ufw-preexisting.log" \
  UFw_RESTORE_SYSTEMD_LOG="$WORK_DIR/ufw-preexisting-systemd.log" \
  BACKUP_DIR="$ufw_restore_dir" DRY_RUN=0 PATH="$ufw_restore_bin:$PATH" bash -c '
    source "$1/lib/common.sh"
    RED= GREEN= YELLOW= RESET= BOLD=
    WARNINGS=0
    restore_ufw_firewall_state
    restore_systemd_states
  ' _ "$PROG_DIR" &&
  [[ ! -s "$WORK_DIR/ufw-preexisting.log" ]] &&
  [[ ! -s "$WORK_DIR/ufw-preexisting-systemd.log" ]]; then
  pass 'restore preserves manually active UFW even when ufw.service was inactive'
else
  fail 'restore preserves manually active UFW even when ufw.service was inactive'
fi

# Legacy backups without an explicit UFW snapshot must never disable an unknown firewall.
rm -f "$ufw_restore_dir/ufw-state.tsv" "$WORK_DIR/ufw-legacy.log" "$WORK_DIR/ufw-legacy-systemd.log"
if UFw_RESTORE_LOG="$WORK_DIR/ufw-legacy.log" \
  UFw_RESTORE_SYSTEMD_LOG="$WORK_DIR/ufw-legacy-systemd.log" \
  BACKUP_DIR="$ufw_restore_dir" DRY_RUN=0 PATH="$ufw_restore_bin:$PATH" bash -c '
    source "$1/lib/common.sh"
    RED= GREEN= YELLOW= RESET= BOLD=
    WARNINGS=0
    restore_ufw_firewall_state
    restore_systemd_states
  ' _ "$PROG_DIR" &&
  [[ ! -s "$WORK_DIR/ufw-legacy.log" ]] &&
  [[ ! -s "$WORK_DIR/ufw-legacy-systemd.log" ]]; then
  pass 'legacy backups preserve UFW when the original firewall state is unknown'
else
  fail 'legacy backups preserve UFW when the original firewall state is unknown'
fi

# Socket units must be stopped before their services during restore, or
# systemd reactivates the service on socket traffic right after the stop.
socket_order_dir="$WORK_DIR/socket-order-backup"
socket_order_bin="$WORK_DIR/socket-order-bin"
mkdir -p "$socket_order_dir" "$socket_order_bin"
printf 'dnscrypt-proxy.service\tdisabled\tinactive\t\n' \
  >"$socket_order_dir/systemd-units.tsv"
printf 'dnscrypt-proxy.socket\tdisabled\tinactive\t\n' \
  >>"$socket_order_dir/systemd-units.tsv"
chmod 0600 "$socket_order_dir/systemd-units.tsv"
cat >"$socket_order_bin/systemctl" <<'MOCK'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$SOCKET_ORDER_LOG"
if [[ "${1:-}" == is-enabled ]]; then
  printf 'disabled\n'
  exit 0
fi
exit 0
MOCK
chmod +x "$socket_order_bin/systemctl"
: >"$WORK_DIR/socket-order.log"
if SOCKET_ORDER_LOG="$WORK_DIR/socket-order.log" BACKUP_DIR="$socket_order_dir" \
  DRY_RUN=0 PATH="$socket_order_bin:$PATH" bash -c '
    source "$1/lib/restore-policy.sh"
    source "$1/lib/common.sh"
    RED= GREEN= YELLOW= RESET= BOLD=
    WARNINGS=0
    restore_systemd_states
  ' _ "$PROG_DIR" &&
  socket_stop_line=$(grep -n 'stop dnscrypt-proxy.socket' "$WORK_DIR/socket-order.log" | head -n1 | cut -d: -f1) &&
  service_stop_line=$(grep -n 'stop dnscrypt-proxy.service' "$WORK_DIR/socket-order.log" | head -n1 | cut -d: -f1) &&
  [[ -n "$socket_stop_line" && -n "$service_stop_line" &&
    "$socket_stop_line" -lt "$service_stop_line" ]]; then
  pass 'restore stops a socket unit before its service'
else
  fail 'restore stops a socket unit before its service'
  cat "$WORK_DIR/socket-order.log" >&2
fi

# Contradictory component flags are rejected before any change.
assert_exit 1 "$PROG_DIR/moriarty.sh" --skip-network --force-profile-dns
pass 'skip-network rejects force-profile-dns'
assert_exit 1 "$PROG_DIR/moriarty.sh" --skip-network --force-profile-identity
pass 'skip-network rejects force-profile-identity'
assert_exit 1 "$PROG_DIR/moriarty.sh" --skip-identity --force-profile-identity
pass 'skip-identity rejects force-profile-identity'
assert_exit 1 "$PROG_DIR/moriarty.sh" --skip-dns --force-profile-dns
pass 'skip-dns rejects force-profile-dns'

# dry-run must reflect identity/network semantics.
"$PROG_DIR/moriarty.sh" --dry-run --yes --no-color --skip-identity \
  >"$WORK_DIR/dry-skip-identity.out" 2>&1 || true
if grep -q 'identity skipped by --skip-identity' "$WORK_DIR/dry-skip-identity.out"; then
  pass 'dry-run reports --skip-identity'
else
  fail 'dry-run reports --skip-identity'
fi
"$PROG_DIR/moriarty.sh" --dry-run --yes --no-color --skip-network \
  >"$WORK_DIR/dry-skip-network.out" 2>&1 || true
if grep -q 'DNS needs effective dns=none' "$WORK_DIR/dry-skip-network.out"; then
  pass 'dry-run documents --skip-network DNS requirement'
else
  fail 'dry-run documents --skip-network DNS requirement'
fi

# Effective NetworkManager dns parsing and fail-closed gate.
mock_nm="$WORK_DIR/mock-nm"
mkdir -p "$mock_nm"
cat >"$mock_nm/NetworkManager" <<'MOCK'
#!/usr/bin/env bash
printf '[main]\n'
printf '%s\n' "${FAKE_NM_DNS:-dns=default}"
if [[ -n ${FAKE_NM_LATE_DNS:-} ]]; then
  printf '\n[main]\n'
  printf '%s\n' "$FAKE_NM_LATE_DNS"
fi
MOCK
chmod +x "$mock_nm/NetworkManager"

if [[ "$(FAKE_NM_DNS='dns=none' PATH="$mock_nm:$PATH" bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  nm_effective_dns
' _ "$PROG_DIR")" == 'none' ]]; then
  pass 'effective dns=none is parsed from NetworkManager --print-config'
else
  fail 'effective dns=none is parsed from NetworkManager --print-config'
fi

if [[ "$(FAKE_NM_DNS='dns=none' FAKE_NM_LATE_DNS='dns=default' PATH="$mock_nm:$PATH" bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  nm_effective_dns
' _ "$PROG_DIR")" == 'default' ]]; then
  pass 'later main.dns in merged configuration wins'
else
  fail 'later main.dns in merged configuration wins'
fi

if FAKE_NM_DNS='dns=default' PATH="$mock_nm:$PATH" bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  require_effective_dns_none
' _ "$PROG_DIR" >/dev/null 2>&1; then
  fail 'skip-network gate rejects effective dns=default'
else
  pass 'skip-network gate rejects effective dns=default'
fi

if FAKE_NM_DNS='dns=none' PATH="$mock_nm:$PATH" bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  require_effective_dns_none
' _ "$PROG_DIR" >/dev/null 2>&1; then
  pass 'skip-network gate accepts effective dns=none'
else
  fail 'skip-network gate accepts effective dns=none'
fi

# dry-run must reflect component skips instead of advertising disabled phases.
"$PROG_DIR/moriarty.sh" --dry-run --yes --no-color --skip-dns \
  >"$WORK_DIR/dry-skip-dns.out" 2>&1 || true
"$PROG_DIR/moriarty.sh" --dry-run --yes --no-color \
  >"$WORK_DIR/dry-default.out" 2>&1 || true
if grep -q 'Pending reboot' "$WORK_DIR/dry-default.out" &&
  grep -q '90-dns-none.conf' "$WORK_DIR/dry-default.out" &&
  grep -q 'Needs network connectivity' "$WORK_DIR/dry-default.out"; then
  pass 'dry-run lists files, connectivity and pending-reboot items'
else
  fail 'dry-run lists files, connectivity and pending-reboot items'
fi

if grep -q 'skipped by --skip-dns' "$WORK_DIR/dry-skip-dns.out" &&
  ! grep -q '90-dns-none' "$WORK_DIR/dry-skip-dns.out" &&
  grep -q 'none (DNS phase skipped)' "$WORK_DIR/dry-skip-dns.out"; then
  pass 'dry-run reports --skip-dns'
else
  fail 'dry-run reports --skip-dns'
fi

# Sysctl compatibility and opt-in performance profiles.
"$PROG_DIR/moriarty.sh" --dry-run --yes --no-color >"$WORK_DIR/dry-default.out" 2>&1 || true
if grep -q 'performance: none' "$WORK_DIR/dry-default.out"; then
  pass 'dry-run reports performance: none by default'
else
  fail 'dry-run reports performance: none by default'
fi
assert_exit 1 "$PROG_DIR/moriarty.sh" --dry-run --performance turbo
pass 'invalid performance profile exits 1'

balanced_sysctl="$WORK_DIR/sysctl-balanced.conf"
strict_sysctl="$WORK_DIR/sysctl-strict.conf"
bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  build_sysctl_candidate "$2"
  PROFILE=strict
  build_sysctl_candidate "$3"
' _ "$PROG_DIR" "$balanced_sysctl" "$strict_sysctl"
if ! grep -Eq '^net\.ipv4\.conf\..*\.arp_filter' "$balanced_sysctl" &&
  ! grep -Eq '^net\.ipv4\.tcp_synack_retries' "$balanced_sysctl" &&
  ! grep -Eq '^kernel\.sysrq' "$balanced_sysctl"; then
  pass 'balanced profile omits arp_filter, tcp_synack_retries and sysrq'
else
  fail 'balanced profile omits arp_filter, tcp_synack_retries and sysrq'
fi
if grep -Eq '^kernel\.sysrq = 0$' "$strict_sysctl"; then
  pass 'strict profile disables SysRq'
else
  fail 'strict profile disables SysRq'
fi

mock_sysctl="$WORK_DIR/mock-sysctl"
mkdir -p "$mock_sysctl"
cat >"$mock_sysctl/sysctl" <<'MOCK'
#!/usr/bin/env bash
if [[ "$1" == '-n' && "$2" == 'net.ipv4.tcp_available_congestion_control' ]]; then
  printf 'reno cubic bbr\n'
  exit 0
fi
exit 1
MOCK
chmod +x "$mock_sysctl/sysctl"

for mode in none bbr balanced; do
  perf_out="$WORK_DIR/perf-$mode.conf"
  PATH="$mock_sysctl:$PATH" bash -c '
    source "$1/moriarty.sh"
    trap - EXIT
    PERFORMANCE=$2
    build_performance_candidate "$3"
  ' _ "$PROG_DIR" "$mode" "$perf_out"
done
if [[ ! -s "$WORK_DIR/perf-none.conf" ]]; then
  pass 'performance profile defaults to no tuning'
else
  fail 'performance profile defaults to no tuning'
fi
if grep -q 'tcp_congestion_control = bbr' "$WORK_DIR/perf-bbr.conf" &&
  ! grep -q 'tcp_max_syn_backlog' "$WORK_DIR/perf-bbr.conf"; then
  pass 'performance bbr only sets BBR and fq'
else
  fail 'performance bbr only sets BBR and fq'
fi
if grep -q 'tcp_max_syn_backlog = 8192' "$WORK_DIR/perf-balanced.conf"; then
  pass 'performance balanced includes TCP backlog tuning'
else
  fail 'performance balanced includes TCP backlog tuning'
fi

# --check fixtures and mocks: verify exit codes and component coverage.
check_bin="$WORK_DIR/check-bin"
check_root="$WORK_DIR/check-root"
check_map="$WORK_DIR/check-sysctl.map"
mkdir -p "$check_bin"
cat >"$check_bin/sysctl" <<'MOCK'
#!/usr/bin/env bash
if [[ "$1" == '-n' ]]; then
  key=${2:-}
  [[ -n "$key" ]] || exit 1
  value=$(awk -F '\t' -v k="$key" '$1 == k { print $2; found = 1 } END { exit !found }' "$SYSCTL_MAP") || exit 1
  printf '%s\n' "$value"
  exit 0
fi
exit 1
MOCK
cat >"$check_bin/systemctl" <<'MOCK'
#!/usr/bin/env bash
action=${1:-}
shift || true
last=${!#:-}
case "$action" in
  is-active)
    [[ " ${FAKE_ACTIVE:-} " == *" $last "* ]] && exit 0
    exit 3
    ;;
  is-enabled)
    [[ " ${FAKE_ENABLED:-} " == *" $last "* ]] && exit 0
    exit 1
    ;;
esac
exit 0
MOCK
cat >"$check_bin/dig" <<'MOCK'
#!/usr/bin/env bash
if [[ ${FAKE_DIG_FAIL_FIRST:-0} == 1 ]]; then
  state=${FAKE_DIG_STATE:?}
  count=0
  if [[ -f "$state" ]]; then
    read -r count <"$state"
  fi
  count=$((count + 1))
  printf '%s\n' "$count" >"$state"
  ((count > 1)) || exit 1
fi
[[ ${FAKE_DIG_OK:-1} == 1 ]] || exit 1
printf '93.184.216.34\n'
MOCK
cat >"$check_bin/getent" <<'MOCK'
#!/usr/bin/env bash
[[ ${FAKE_GETENT_OK:-1} == 1 ]] || exit 1
printf '93.184.216.34 example.com\n'
MOCK
cat >"$check_bin/resolvectl" <<'MOCK'
#!/usr/bin/env bash
[[ "$1" == 'dns' ]] || exit 0
printf 'Link 2 (eth0): %s\n' "${FAKE_RESOLVECTL:-127.0.0.1}"
MOCK
cat >"$check_bin/nmcli" <<'MOCK'
#!/usr/bin/env bash
if [[ "$1" == '-t' && "$2" == '-f' && "$3" == 'UUID,TYPE' && "$4" == 'connection' && "$5" == 'show' ]]; then
  printf '%s\n' "${FAKE_NM_LIST:-11111111-1111-1111-1111-111111111111:802-3-ethernet}"
  exit 0
fi
if [[ "$1" == '-g' ]]; then
  case "$2" in
    connection.type) printf '802-3-ethernet\n' ;;
    ipv4.method) printf 'auto\n' ;;
    ipv4.dns) printf '%s\n' "${FAKE_NM_DNS4:-}" ;;
    ipv4.ignore-auto-dns) printf '%s\n' "${FAKE_NM_IGNORE4:-yes}" ;;
    ipv6.method) printf 'auto\n' ;;
    ipv6.dns) printf '%s\n' "${FAKE_NM_DNS6:-}" ;;
    ipv6.ignore-auto-dns) printf '%s\n' "${FAKE_NM_IGNORE6:-yes}" ;;
    *) printf '\n' ;;
  esac
  exit 0
fi
exit 0
MOCK
cat >"$check_bin/NetworkManager" <<'MOCK'
#!/usr/bin/env bash
printf '%s\n' '[main]'
printf 'dns=%s\n' "${FAKE_NM_MODE:-none}"
printf '%s\n' '[connection]'
printf '%s\n' 'connection.stable-id=${CONNECTION}/${BOOT}'
MOCK
cat >"$check_bin/dnscrypt-proxy" <<'MOCK'
#!/usr/bin/env bash
if [[ "${1:-}" == '-version' ]]; then
  printf '%s\n' "${FAKE_DNSCRYPT_VERSION:-2.1.21}"
  exit 0
fi
[[ ${FAKE_DNSCRYPT_LIST_FAIL:-0} == 1 ]] && exit 1
if [[ ${FAKE_DNSCRYPT_LIST_DROP:-0} == 1 ]]; then
  printf '%s\n' quad9-dnscrypt-ip4-nofilter-pri
else
  printf '%s\n' quad9-dnscrypt-ip4-nofilter-pri dns.digitale-gesellschaft.ch
fi
MOCK
cat >"$check_bin/timeout" <<'MOCK'
#!/usr/bin/env bash
if [[ -n ${FAKE_TIMEOUT_LOG:-} ]]; then printf '%s\n' "$*" >>"$FAKE_TIMEOUT_LOG"; fi
while [[ ${1:-} == --kill-after=* ]]; do shift; done
shift
exec "$@"
MOCK
cat >"$check_bin/modinfo" <<'MOCK'
#!/usr/bin/env bash
if [[ "${FAKE_BBR_MODULE_PRESENT:-0}" == 1 &&
  "${1:-}" == '-F' && "${2:-}" == 'filename' && "${3:-}" == 'tcp_bbr' ]]; then
  printf '%s\n' '/usr/lib/modules/mock/kernel/net/ipv4/tcp_bbr.ko.zst'
  exit 0
fi
exit 1
MOCK
cat >"$check_bin/modprobe" <<'MOCK'
#!/usr/bin/env bash
module=${!#:-}
if [[ ${FAKE_MODPROBE_BUILTIN:-0} == 1 ]]; then
  printf 'builtin %s\n' "$module"
  exit 0
fi
if [[ ${FAKE_MODPROBE_UNBLOCKED:-0} == 1 ]]; then
  printf 'insmod /lib/modules/test/%s.ko\n' "$module"
  exit 0
fi
printf 'install /bin/false\n'
exit 0
MOCK
cat >"$check_bin/ufw" <<'MOCK'
#!/usr/bin/env bash
if [[ "${1:-}" == status && "${2:-}" == verbose ]]; then
  printf '%s\n' "${FAKE_UFW_VERBOSE:-Status: active}"
  [[ -n "${FAKE_UFW_VERBOSE:-}" ]] ||
    printf '%s\n' 'Default: deny (incoming), allow (outgoing), deny (routed)'
  exit 0
fi
if [[ "${1:-}" == status ]]; then
  if [[ "${FAKE_UFW_ACTIVE:-0}" == 1 ]]; then
    printf 'Status: active\n'
  else
    printf 'Status: inactive\n'
  fi
  exit 0
fi
exit 0
MOCK
chmod +x "$check_bin"/*

mkdir -p \
  "$check_root/etc/sysctl.d" \
  "$check_root/etc/modprobe.d" \
  "$check_root/etc/NetworkManager/conf.d" \
  "$check_root/etc/dnscrypt-proxy" \
  "$check_root/etc/systemd/resolved.conf.d" \
  "$check_root/etc/avahi" \
  "$check_root/etc/ufw"
printf '# fixture\n' >"$check_root/etc/sysctl.d/99-moriarty-hardening.conf"
printf '# fixture\n' >"$check_root/etc/modprobe.d/99-moriarty-blacklist.conf"
printf '[connection]\nconnection.stable-id=${CONNECTION}/${BOOT}\nethernet.cloned-mac-address=stable\n' \
  >"$check_root/etc/NetworkManager/conf.d/00-moriarty-identity.conf"
printf '[main]\ndns=none\n' >"$check_root/etc/NetworkManager/conf.d/90-dns-none.conf"
printf '# fixture\n' >"$check_root/etc/dnscrypt-proxy/dnscrypt-proxy.toml"
printf '# fixture\n' >"$check_root/etc/systemd/resolved.conf.d/99-moriarty-dns.conf"
printf 'nameserver 127.0.0.1\n' >"$check_root/etc/resolv.conf"
printf '[publish]\ndisable-publishing=yes\n' >"$check_root/etc/avahi/avahi-daemon.conf"
cat >"$check_root/etc/ufw/sysctl.conf" <<'FIXTURE'
net/ipv4/conf/all/rp_filter=2
net/ipv4/conf/default/rp_filter=2
net/ipv4/conf/all/log_martians=1
net/ipv4/conf/default/log_martians=1
FIXTURE

check_cand="$WORK_DIR/check-hardening.conf"
bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  build_sysctl_candidate "$2"
' _ "$PROG_DIR" "$check_cand"
awk -F '=' '
  /^[a-z]/ {
    key = $1
    gsub(/[[:space:]]/, "", key)
    value = $0
    sub(/^[^=]*=/, "", value)
    gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
    printf "%s\t%s\n", key, value
  }
' "$check_cand" >"$check_map"
printf 'net.ipv4.tcp_available_congestion_control\treno cubic bbr\n' >>"$check_map"

clone_check_root() {
  local target
  target=$(mktemp -d "$WORK_DIR/root.XXXXXX")
  cp -a "$check_root/." "$target/"
  printf '%s' "$target"
}

run_check_fixture() {
  local root=$1 output=$2 report_path
  shift 2
  local rc=0
  env MORIARTY_ROOT="$root" PATH="$check_bin:$PATH" \
    SYSCTL_MAP="${SYSCTL_MAP:-$check_map}" \
    FAKE_ACTIVE="${FAKE_ACTIVE-dnscrypt-proxy.service}" \
    FAKE_ENABLED="${FAKE_ENABLED-}" \
    FAKE_DIG_OK="${FAKE_DIG_OK-1}" \
    FAKE_DIG_FAIL_FIRST="${FAKE_DIG_FAIL_FIRST-0}" \
    FAKE_DIG_STATE="${FAKE_DIG_STATE:-$WORK_DIR/dig-state}" \
    FAKE_GETENT_OK="${FAKE_GETENT_OK-1}" \
    FAKE_RESOLVECTL="${FAKE_RESOLVECTL-127.0.0.1}" \
    FAKE_NM_MODE="${FAKE_NM_MODE-none}" \
    FAKE_NM_DNS4="${FAKE_NM_DNS4-}" \
    FAKE_NM_DNS6="${FAKE_NM_DNS6-}" \
    FAKE_NM_IGNORE4="${FAKE_NM_IGNORE4-yes}" \
    FAKE_NM_IGNORE6="${FAKE_NM_IGNORE6-yes}" \
    FAKE_NM_LIST="${FAKE_NM_LIST-11111111-1111-1111-1111-111111111111:802-3-ethernet}" \
    FAKE_MODPROBE_UNBLOCKED="${FAKE_MODPROBE_UNBLOCKED-0}" \
    FAKE_MODPROBE_BUILTIN="${FAKE_MODPROBE_BUILTIN-0}" \
    FAKE_DNSCRYPT_LIST_FAIL="${FAKE_DNSCRYPT_LIST_FAIL-0}" \
    FAKE_DNSCRYPT_LIST_DROP="${FAKE_DNSCRYPT_LIST_DROP-0}" \
    FAKE_DNSCRYPT_VERSION="${FAKE_DNSCRYPT_VERSION-2.1.21}" \
    FAKE_TIMEOUT_LOG="${FAKE_TIMEOUT_LOG:-$WORK_DIR/timeout.log}" \
    FAKE_BBR_MODULE_PRESENT="${FAKE_BBR_MODULE_PRESENT-0}" \
    FAKE_UFW_ACTIVE="${FAKE_UFW_ACTIVE-0}" \
    FAKE_UFW_VERBOSE="${FAKE_UFW_VERBOSE-}" \
    MORIARTY_CHECK_LOCK_TIMEOUT="${MORIARTY_CHECK_LOCK_TIMEOUT-30}" \
    bash "$PROG_DIR/moriarty.sh" --check --no-color "$@" >"$output" 2>&1 || rc=$?
  report_path=$(sed -n 's/^Full report saved to //p' "$output" | tail -n 1)
  [[ -z "$report_path" ]] || CHECK_REPORTS+=("$report_path")
  return "$rc"
}

if run_check_fixture "$check_root" "$WORK_DIR/check-good.out"; then
  pass 'check passes on a complete fixture'
else
  fail 'check passes on a complete fixture'
  cat "$WORK_DIR/check-good.out" >&2
fi

# resolvectl lists multiple DNS servers on one line separated by spaces.
# Moriarty runs with IFS set to newline/tab, so verify_dns must split the
# line explicitly instead of relying on word splitting.
FAKE_RESOLVECTL='127.0.0.1 ::1'
if run_check_fixture "$check_root" "$WORK_DIR/check-resolvectl-two-loopback.out"; then
  pass 'check accepts two loopback DNS servers on one resolvectl line'
else
  fail 'check accepts two loopback DNS servers on one resolvectl line'
  cat "$WORK_DIR/check-resolvectl-two-loopback.out" >&2
fi
FAKE_RESOLVECTL='127.0.0.1 8.8.8.8'
if run_check_fixture "$check_root" "$WORK_DIR/check-resolvectl-foreign.out"; then
  fail 'check rejects a foreign DNS server listed after a loopback'
  cat "$WORK_DIR/check-resolvectl-foreign.out" >&2
elif grep -Fq 'foreign DNS server 8.8.8.8' "$WORK_DIR/check-resolvectl-foreign.out" &&
  ! grep -Fq '127.0.0.18.8.8.8' "$WORK_DIR/check-resolvectl-foreign.out"; then
  pass 'check rejects a foreign DNS server listed after a loopback'
else
  fail 'check rejects a foreign DNS server listed after a loopback'
  cat "$WORK_DIR/check-resolvectl-foreign.out" >&2
fi
# resolvectl wraps long server lists onto continuation lines without a colon.
FAKE_RESOLVECTL=$'127.0.0.1\n        ::1\n        8.8.8.8'
if run_check_fixture "$check_root" "$WORK_DIR/check-resolvectl-wrapped.out"; then
  fail 'check rejects a foreign DNS server on a wrapped resolvectl line'
  cat "$WORK_DIR/check-resolvectl-wrapped.out" >&2
elif grep -Fq 'foreign DNS server 8.8.8.8' "$WORK_DIR/check-resolvectl-wrapped.out" &&
  ! grep -Fq 'foreign DNS server :1' "$WORK_DIR/check-resolvectl-wrapped.out"; then
  pass 'check rejects a foreign DNS server on a wrapped resolvectl line'
else
  fail 'check rejects a foreign DNS server on a wrapped resolvectl line'
  cat "$WORK_DIR/check-resolvectl-wrapped.out" >&2
fi
unset FAKE_RESOLVECTL

# --check --enable-firewall must verify the managed policies even when UFW
# was already active before Moriarty ran.
firewall_check_root=$(clone_check_root)
mkdir -p "$firewall_check_root/etc/default"
printf 'IPV6=yes\n' >"$firewall_check_root/etc/default/ufw"
FAKE_UFW_ACTIVE=1
if run_check_fixture "$firewall_check_root" "$WORK_DIR/check-firewall-active-ok.out" \
  --enable-firewall; then
  pass 'check verifies an already-active UFW using the managed policies'
else
  fail 'check verifies an already-active UFW using the managed policies'
  cat "$WORK_DIR/check-firewall-active-ok.out" >&2
fi
FAKE_UFW_VERBOSE='Status: active
Default: allow (incoming), allow (outgoing), deny (routed)'
if run_check_fixture "$firewall_check_root" "$WORK_DIR/check-firewall-active-wrong.out" \
  --enable-firewall; then
  fail 'check rejects an already-active UFW with unmanaged policies'
  cat "$WORK_DIR/check-firewall-active-wrong.out" >&2
elif grep -Fq 'UFW state, policies or IPv6 defaults do not match' \
  "$WORK_DIR/check-firewall-active-wrong.out"; then
  pass 'check rejects an already-active UFW with unmanaged policies'
else
  fail 'check rejects an already-active UFW with unmanaged policies'
  cat "$WORK_DIR/check-firewall-active-wrong.out" >&2
fi
unset FAKE_UFW_ACTIVE FAKE_UFW_VERBOSE

# Without the ufw command, firewall verification reports missing rather
# than an unreadable status captured from a command-not-found failure.
firewall_missing_bin="$WORK_DIR/firewall-missing-bin"
firewall_missing_report="$WORK_DIR/firewall-missing-report.txt"
mkdir -p "$firewall_missing_bin"
: >"$firewall_missing_report"
if bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  CHECK_ONLY=1
  FIREWALL_ALREADY_ACTIVE=0
  REPORT_FILE="$2"
  PATH="$3"
  verify_firewall_profile
' _ "$PROG_DIR" "$firewall_missing_report" "$firewall_missing_bin" \
  >"$WORK_DIR/firewall-missing.out" 2>&1 &&
  grep -Fq '[missing] ufw command is not installed' \
    "$firewall_missing_report" &&
  grep -Fq 'ufw command is not installed' "$WORK_DIR/firewall-missing.out" &&
  ! grep -Fq 'cannot read UFW status' "$WORK_DIR/firewall-missing.out"; then
  pass 'firewall verification reports missing when ufw is not installed'
else
  fail 'firewall verification reports missing when ufw is not installed'
  cat "$WORK_DIR/firewall-missing.out" >&2
  cat "$firewall_missing_report" >&2
fi

# Without dig, DNS verification reports the missing command instead of
# treating both dig-backed probes as query failures.
dig_missing_bin="$WORK_DIR/dig-missing-bin"
dig_missing_root="$WORK_DIR/dig-missing-root"
mkdir -p "$dig_missing_bin" "$dig_missing_root/etc"
printf 'nameserver 127.0.0.1\n' >"$dig_missing_root/etc/resolv.conf"
ln -s /usr/bin/grep "$dig_missing_bin/grep"
cat >"$dig_missing_bin/systemctl" <<'MOCK'
#!/bin/bash
exit 0
MOCK
cat >"$dig_missing_bin/getent" <<'MOCK'
#!/bin/bash
exit 0
MOCK
chmod +x "$dig_missing_bin/systemctl" "$dig_missing_bin/getent"
: >"$WORK_DIR/dig-missing-report.txt"
if bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  CHECK_ONLY=1
  ROOT_PREFIX="$2"
  REPORT_FILE="$3"
  PATH="$4"
  verify_dns
' _ "$PROG_DIR" "$dig_missing_root" "$WORK_DIR/dig-missing-report.txt" \
  "$dig_missing_bin" >"$WORK_DIR/dig-missing.out" 2>&1 &&
  grep -Fq '[missing] dig command is not installed (bind package)' \
    "$WORK_DIR/dig-missing-report.txt" &&
  ! grep -Fq 'direct DNSCrypt query failed after retries' \
    "$WORK_DIR/dig-missing-report.txt"; then
  pass 'DNS verification reports missing when dig is not installed'
else
  fail 'DNS verification reports missing when dig is not installed'
  cat "$WORK_DIR/dig-missing-report.txt" >&2
  cat "$WORK_DIR/dig-missing.out" >&2
fi

# --check takes a shared lock so a timer-driven check cannot observe the
# tree mid-apply; on timeout it warns and proceeds diagnostic-only.
lock_check_root=$(clone_check_root)
mkdir -p "$lock_check_root/run/lock"
: >"$lock_check_root/run/lock/moriarty.lock"
setsid flock -x "$lock_check_root/run/lock/moriarty.lock" sleep 10 &
lock_holder=$!
sleep 1
MORIARTY_CHECK_LOCK_TIMEOUT=1
if run_check_fixture "$lock_check_root" "$WORK_DIR/check-lock-timeout.out" &&
  grep -Fq 'could not acquire the shared Moriarty lock' \
    "$WORK_DIR/check-lock-timeout.out"; then
  pass 'check warns and proceeds when the shared lock is held by apply'
else
  fail 'check warns and proceeds when the shared lock is held by apply'
  cat "$WORK_DIR/check-lock-timeout.out" >&2
fi
unset MORIARTY_CHECK_LOCK_TIMEOUT
kill -- -"$lock_holder" 2>/dev/null
wait "$lock_holder" 2>/dev/null || true

# Retained check reports are pruned to the five newest regular files;
# symlinks with the same prefix are never followed or removed.
report_prune_dir="$WORK_DIR/check-reports-prune"
mkdir -p "$report_prune_dir"
for report_index in 1 2 3 4 5 6 7; do
  printf 'report %s\n' "$report_index" \
    >"$report_prune_dir/moriarty-check-report.00${report_index}"
  touch -d "2026-01-0${report_index} 00:00:00" \
    "$report_prune_dir/moriarty-check-report.00${report_index}"
done
ln -s "$report_prune_dir/moriarty-check-report.007" \
  "$report_prune_dir/moriarty-check-report.link"
if bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  prune_check_reports "$2"
' _ "$PROG_DIR" "$report_prune_dir" &&
  [[ $(find "$report_prune_dir" -maxdepth 1 -type f \
    -name 'moriarty-check-report.*' | wc -l) -eq 5 &&
  -f "$report_prune_dir/moriarty-check-report.007" &&
  ! -e "$report_prune_dir/moriarty-check-report.001" &&
  -L "$report_prune_dir/moriarty-check-report.link" ]]; then
  pass 'check report retention keeps the five newest regular reports'
else
  fail 'check report retention keeps the five newest regular reports'
fi

# The persistent report must use a fresh, private pathname and never follow
# the historical predictable /tmp path if an unprivileged user planted a symlink.
legacy_report=/tmp/moriarty-check-report.txt
report_marker="$WORK_DIR/report-marker"
if [[ ! -e "$legacy_report" && ! -L "$legacy_report" ]]; then
  printf 'keep-this-content\n' >"$report_marker"
  ln -s "$report_marker" "$legacy_report"
  if run_check_fixture "$check_root" "$WORK_DIR/check-report-safe.out" &&
    [[ "$(cat "$report_marker")" == 'keep-this-content' ]]; then
    pass 'check report does not follow a predictable /tmp symlink'
  else
    fail 'check report does not follow a predictable /tmp symlink'
    cat "$WORK_DIR/check-report-safe.out" >&2
  fi
  rm -f -- "$legacy_report"
else
  log 'SKIP: legacy check-report path already exists; preserving it.'
  run_check_fixture "$check_root" "$WORK_DIR/check-report-safe.out" || true
fi
saved_report=$(sed -n 's/^Full report saved to //p' "$WORK_DIR/check-report-safe.out" | tail -n 1)
if [[ -n "$saved_report" && -f "$saved_report" && "$(stat -c '%a' "$saved_report")" == 600 ]]; then
  pass 'persistent check report is created with private permissions'
else
  fail 'persistent check report is created with private permissions'
fi
[[ -z "$saved_report" ]] || rm -f -- "$saved_report"

# Built-in modules are reported as unsupported, not as policy mismatches.
if FAKE_MODPROBE_BUILTIN=1 run_check_fixture "$check_root" "$WORK_DIR/check-builtin.out"; then
  saved_report=$(sed -n 's/^Full report saved to //p' "$WORK_DIR/check-builtin.out" | tail -n 1)
  if [[ -n "$saved_report" ]] &&
    grep -q 'module dccp is built in' "$saved_report" &&
    ! grep -Fq '[mismatch] module dccp' "$saved_report"; then
    pass 'check recognizes kmod builtin output without a false mismatch'
  else
    fail 'check recognizes kmod builtin output without a false mismatch'
    cat "$WORK_DIR/check-builtin.out" >&2
  fi
  [[ -z "$saved_report" ]] || rm -f -- "$saved_report"
else
  fail 'check accepts a kernel with built-in modules'
  cat "$WORK_DIR/check-builtin.out" >&2
fi

# A single transient direct DNS query failure must be retried by --check.
dig_retry_state="$WORK_DIR/check-dig-retry.state"
rm -f -- "$dig_retry_state"
if FAKE_DIG_FAIL_FIRST=1 FAKE_DIG_STATE="$dig_retry_state" \
  run_check_fixture "$check_root" "$WORK_DIR/check-dig-retry.out" &&
  [[ $(cat "$dig_retry_state") -ge 3 ]]; then
  pass 'check retries a transient direct DNSCrypt query failure'
else
  fail 'check retries a transient direct DNSCrypt query failure'
  cat "$WORK_DIR/check-dig-retry.out" >&2
fi

if ! FAKE_DIG_OK=0 run_check_fixture "$check_root" "$WORK_DIR/check-dig-fail.out" &&
  grep -q 'direct DNSCrypt query failed after retries' "$WORK_DIR/check-dig-fail.out"; then
  pass 'check still reports DNSCrypt failure after all retries'
else
  fail 'check still reports DNSCrypt failure after all retries'
fi

if ! FAKE_ACTIVE='' run_check_fixture "$check_root" "$WORK_DIR/check-dnscrypt-off.out"; then
  pass 'check fails when dnscrypt is stopped'
else
  fail 'check fails when dnscrypt is stopped'
fi
if grep -q 'dnscrypt-proxy.service is not active' "$WORK_DIR/check-dnscrypt-off.out"; then
  pass 'check names the inactive dnscrypt service'
else
  fail 'check names the inactive dnscrypt service'
fi

resolv_root=$(clone_check_root)
printf 'nameserver 8.8.8.8\n' >"$resolv_root/etc/resolv.conf"
if ! run_check_fixture "$resolv_root" "$WORK_DIR/check-resolv.out" &&
  grep -q 'resolv.conf does not point to 127.0.0.1' "$WORK_DIR/check-resolv.out"; then
  pass 'check fails on a foreign resolv.conf'
else
  fail 'check fails on a foreign resolv.conf'
  cat "$WORK_DIR/check-resolv.out" >&2
fi

resolv_comment_root=$(clone_check_root)
printf 'nameserver 127.0.0.1 # managed by Moriarty\n' \
  >"$resolv_comment_root/etc/resolv.conf"
if run_check_fixture "$resolv_comment_root" "$WORK_DIR/check-resolv-comment.out"; then
  pass 'check accepts an inline comment in resolv.conf'
else
  fail 'check accepts an inline comment in resolv.conf'
  cat "$WORK_DIR/check-resolv-comment.out" >&2
fi

if ! FAKE_NM_MODE='default' run_check_fixture "$check_root" "$WORK_DIR/check-dnsmode.out" &&
  grep -q "main.dns is 'default'" "$WORK_DIR/check-dnsmode.out"; then
  pass 'check fails when NetworkManager effective dns is not none'
else
  fail 'check fails when NetworkManager effective dns is not none'
fi

if ! FAKE_NM_DNS6='2001:4860:4860::8888' run_check_fixture "$check_root" "$WORK_DIR/check-ipv6.out" &&
  grep -q 'still carries IPv6 DNS' "$WORK_DIR/check-ipv6.out"; then
  pass 'check fails on residual IPv6 profile DNS'
else
  fail 'check fails on residual IPv6 profile DNS'
fi

bad_sysctl_map="$WORK_DIR/check-bad-sysctl.map"
awk -F '\t' -v OFS='\t' '$1 == "kernel.kptr_restrict" { $2 = "1" } { print }' \
  "$check_map" >"$bad_sysctl_map"
if ! SYSCTL_MAP="$bad_sysctl_map" run_check_fixture "$check_root" "$WORK_DIR/check-sysctl.out" &&
  grep -q 'kernel.kptr_restrict' "$WORK_DIR/check-sysctl.out"; then
  pass 'check fails on a sysctl mismatch'
else
  fail 'check fails on a sysctl mismatch'
fi

if ! FAKE_MODPROBE_UNBLOCKED=1 run_check_fixture "$check_root" "$WORK_DIR/check-modules.out" &&
  grep -q 'is not blocked' "$WORK_DIR/check-modules.out"; then
  pass 'check fails when a module rule is missing'
else
  fail 'check fails when a module rule is missing'
fi

avahi_root=$(clone_check_root)
printf '[publish]\ndisable-publishing=no\n' >"$avahi_root/etc/avahi/avahi-daemon.conf"
if ! run_check_fixture "$avahi_root" "$WORK_DIR/check-avahi.out" &&
  grep -q 'Avahi \[publish\]' "$WORK_DIR/check-avahi.out"; then
  pass 'check fails when Avahi publishing is enabled'
else
  fail 'check fails when Avahi publishing is enabled'
fi

avahi_comment_root=$(clone_check_root)
printf '[publish]\ndisable-publishing=yes # managed by Moriarty\n' \
  >"$avahi_comment_root/etc/avahi/avahi-daemon.conf"
if run_check_fixture "$avahi_comment_root" "$WORK_DIR/check-avahi-comment.out"; then
  pass 'check ignores inline comments in Avahi publishing setting'
else
  fail 'check ignores inline comments in Avahi publishing setting'
  cat "$WORK_DIR/check-avahi-comment.out" >&2
fi

ufw_root=$(clone_check_root)
sed -i 's|^net/ipv4/conf/all/rp_filter=2$|net/ipv4/conf/all/rp_filter=1|' "$ufw_root/etc/ufw/sysctl.conf"
if ! run_check_fixture "$ufw_root" "$WORK_DIR/check-ufw.out" &&
  grep -q 'UFW net/ipv4/conf/all/rp_filter' "$WORK_DIR/check-ufw.out"; then
  pass 'check fails when the UFW sysctl file is misaligned'
else
  fail 'check fails when the UFW sysctl file is misaligned'
fi

ufw_comment_root=$(clone_check_root)
sed -i 's|$| # managed|' "$ufw_comment_root/etc/ufw/sysctl.conf"
if run_check_fixture "$ufw_comment_root" "$WORK_DIR/check-ufw-comments.out"; then
  pass 'check ignores inline comments in the UFW sysctl file'
else
  fail 'check ignores inline comments in the UFW sysctl file'
  cat "$WORK_DIR/check-ufw-comments.out" >&2
fi

perf_root=$(clone_check_root)
printf '# fixture\n' >"$perf_root/etc/sysctl.d/99-moriarty-performance.conf"
perf_cand="$WORK_DIR/check-performance.conf"
PATH="$check_bin:$PATH" SYSCTL_MAP="$check_map" bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  PERFORMANCE=balanced
  build_performance_candidate "$2"
' _ "$PROG_DIR" "$perf_cand"
awk -F '=' '
  /^[a-z]/ {
    key = $1
    gsub(/[[:space:]]/, "", key)
    value = $0
    sub(/^[^=]*=/, "", value)
    gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
    printf "%s\t%s\n", key, value
  }
' "$perf_cand" >>"$check_map"
if run_check_fixture "$perf_root" "$WORK_DIR/check-perf-ok.out" --performance balanced; then
  pass 'check validates the performance profile when enabled'
else
  fail 'check validates the performance profile when enabled'
  cat "$WORK_DIR/check-perf-ok.out" >&2
fi
bad_perf_map="$WORK_DIR/check-bad-perf.map"
awk -F '\t' -v OFS='\t' '$1 == "net.core.default_qdisc" { $2 = "cake" } { print }' \
  "$check_map" >"$bad_perf_map"
if ! SYSCTL_MAP="$bad_perf_map" run_check_fixture "$perf_root" "$WORK_DIR/check-perf-bad.out" --performance balanced &&
  grep -q 'net.core.default_qdisc' "$WORK_DIR/check-perf-bad.out"; then
  pass 'check fails on a performance sysctl mismatch'
else
  fail 'check fails on a performance sysctl mismatch'
fi

no_bbr_map="$WORK_DIR/check-no-bbr.map"
awk -F '\t' -v OFS='\t' '$1 == "net.ipv4.tcp_available_congestion_control" { $2 = "reno cubic" } { print }' \
  "$check_map" >"$no_bbr_map"
if FAKE_BBR_MODULE_PRESENT=1 SYSCTL_MAP="$no_bbr_map" \
  run_check_fixture "$check_root" "$WORK_DIR/check-bbr-unloaded.out" --performance bbr &&
  grep -q 'tcp_bbr is installed but not loaded' "$WORK_DIR/check-bbr-unloaded.out" &&
  ! grep -q 'no settings are applicable on this kernel' "$WORK_DIR/check-bbr-unloaded.out"; then
  pass 'check gives a specific warning for an installed but unloaded BBR module'
else
  fail 'check gives a specific warning for an installed but unloaded BBR module'
  cat "$WORK_DIR/check-bbr-unloaded.out" >&2
fi

if ! FAKE_DNSCRYPT_LIST_FAIL=1 run_check_fixture "$check_root" "$WORK_DIR/check-resolver-fail.out" &&
  grep -q 'could not enumerate resolver metadata' "$WORK_DIR/check-resolver-fail.out"; then
  pass 'check fails when resolver metadata cannot be enumerated'
else
  fail 'check fails when resolver metadata cannot be enumerated'
fi

timeout_log="$WORK_DIR/resolver-timeout.log"
: >"$timeout_log"
if FAKE_TIMEOUT_LOG="$timeout_log" run_check_fixture "$check_root" "$WORK_DIR/check-resolver-timeout.out" &&
  grep -Eq '^--kill-after=5s 30s dnscrypt-proxy -list -config ' "$timeout_log"; then
  pass 'resolver metadata lookup has a hard 30-second timeout'
else
  fail 'resolver metadata lookup has a hard 30-second timeout'
  cat "$timeout_log" >&2
fi

dnscrypt_config_test="$WORK_DIR/dnscrypt-config.toml"
if FAKE_DNSCRYPT_VERSION=2.1.21 PATH="$check_bin:$PATH" bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  build_dnscrypt_config "$2"
' _ "$PROG_DIR" "$dnscrypt_config_test" &&
  grep -Fq 'refresh_delay = 72' "$dnscrypt_config_test" &&
  grep -Fq 'cache_ttl = 168' "$dnscrypt_config_test"; then
  pass 'DNS resolver cache uses a 72-hour refresh and 168-hour freshness window'
else
  fail 'DNS resolver cache uses a 72-hour refresh and 168-hour freshness window'
fi

if ! FAKE_DNSCRYPT_LIST_DROP=1 run_check_fixture "$check_root" "$WORK_DIR/check-resolver-drop.out" &&
  grep -q 'does not satisfy the configured resolver filters' "$WORK_DIR/check-resolver-drop.out"; then
  pass 'check fails when a pinned resolver stops satisfying filters'
else
  fail 'check fails when a pinned resolver stops satisfying filters'
fi

if FAKE_DNSCRYPT_LIST_FAIL=1 PATH="$check_bin:$PATH" \
  bash "$PROG_DIR/moriarty.sh" --check-resolvers --no-color >/dev/null 2>&1; then
  fail '--check-resolvers exits non-zero on enumeration failure'
else
  pass '--check-resolvers exits non-zero on enumeration failure'
fi

skip_root="$WORK_DIR/check-skip-root"
mkdir -p "$skip_root/etc/sysctl.d"
printf '# fixture\n' >"$skip_root/etc/sysctl.d/99-moriarty-hardening.conf"
if run_check_fixture "$skip_root" "$WORK_DIR/check-skips.out" \
  --skip-modules --skip-network --skip-dns --skip-avahi --skip-ufw; then
  pass 'check does not report false errors for skipped components'
else
  fail 'check does not report false errors for skipped components'
  cat "$WORK_DIR/check-skips.out" >&2
fi

missing_root=$(clone_check_root)
rm -f "$missing_root/etc/sysctl.d/99-moriarty-hardening.conf"
if ! run_check_fixture "$missing_root" "$WORK_DIR/check-missing.out" &&
  grep -q '99-moriarty-hardening.conf is missing' "$WORK_DIR/check-missing.out"; then
  pass 'check fails when a managed file is missing'
else
  fail 'check fails when a managed file is missing'
fi

# printk console_loglevel lowered by loglevel=0/Plymouth is acceptable.
printk_ok() {
  bash -c '
    source "$1/moriarty.sh"
    trap - EXIT
    expected_matches kernel.printk "3 3 3 3" "$2"
  ' _ "$PROG_DIR" "$1"
}
if printk_ok '0 3 3 3' && printk_ok '3 3 3 3' &&
  ! printk_ok '3 4 3 3' && ! printk_ok '7 3 3 3'; then
  pass 'printk accepts lower console_loglevel, rejects other drift'
else
  fail 'printk accepts lower console_loglevel, rejects other drift'
fi

# load_and_verify_sysctl must not attribute foreign --system errors to Moriarty.
if grep -Fq 'grep -Fq -- "$(basename "$path")"' "$PROG_DIR/moriarty.sh"; then
  fail 'sysctl load does not attribute errors by basename grep'
else
  pass 'sysctl load does not attribute errors by basename grep'
fi

filtered="$WORK_DIR/filtered.conf"
printf 'kernel.unprivileged_bpf_disabled = 2\n' >"$filtered"
mkdir -p "$WORK_DIR/bpfcase"
if bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  REPORT_FILE="$2/report"
  : >"$REPORT_FILE"
  sysctl() {
    case "${1:-}" in
      -p)
        printf "sysctl: setting key \"kernel.unprivileged_bpf_disabled\": Operation not permitted\n" >&2
        return 1
        ;;
      -n)
        [[ "${2:-}" == "kernel.unprivileged_bpf_disabled" ]] && echo 1
        return 0
        ;;
      --system)
        printf "sysctl: setting key \"some.foreign.key\": Operation not permitted\n" >&2
        return 1
        ;;
    esac
    return 0
  }
  load_and_verify_sysctl "$3"
' _ "$PROG_DIR" "$WORK_DIR/bpfcase" "$filtered" >/dev/null 2>&1; then
  pass 'locked BPF pending-reboot loads despite foreign sysctl errors'
else
  fail 'locked BPF pending-reboot loads despite foreign sysctl errors'
fi

# Rollback must continue after a malformed auxiliary snapshot and report failure.
rollback_bin="$WORK_DIR/rollback-bin"
rollback_backup="$WORK_DIR/rollback-backup"
rollback_log="$WORK_DIR/rollback.log"
mkdir -p "$rollback_bin" "$rollback_backup"
for tool in nmcli sysctl systemctl; do
  cat >"$rollback_bin/$tool" <<'MOCK'
#!/usr/bin/env bash
printf '%s %s\n' "${0##*/}" "$*" >>"$ROLLBACK_LOG"
exit 0
MOCK
  chmod +x "$rollback_bin/$tool"
done
: >"$rollback_backup/MANIFEST"
printf '%s\n' '11111111-1111-1111-1111-111111111111|connection.stable-id|%%%' \
  >"$rollback_backup/networkmanager-identity.tsv"
printf '%s\n' '11111111-1111-1111-1111-111111111111|OQ==|bm8=||bm8=|YXV0bw==|YXV0bw==|' \
  >"$rollback_backup/networkmanager-profiles.tsv"
printf 'kernel.kptr_restrict\tMQ==\n' >"$rollback_backup/sysctl-runtime.tsv"
printf 'dnscrypt-proxy.service\tenabled\tactive\n' >"$rollback_backup/systemd-units.tsv"
if PATH="$rollback_bin:$PATH" ROLLBACK_LOG="$rollback_log" \
  bash -c '
    source "$1/moriarty.sh"
    trap - EXIT
    BACKUP_DIR=$2
    MANIFEST=$2/MANIFEST
    CHANGES_STARTED=1
    rollback_changes
  ' _ "$PROG_DIR" "$rollback_backup" >"$WORK_DIR/rollback.out" 2>&1; then
  fail 'rollback reports incomplete restoration after invalid snapshot data'
else
  if grep -q 'sysctl -w kernel.kptr_restrict=1' "$rollback_log" &&
    grep -q 'systemctl enable dnscrypt-proxy.service' "$rollback_log" &&
    grep -q 'systemctl start dnscrypt-proxy.service' "$rollback_log" &&
    ! grep -q 'nmcli connection modify' "$rollback_log"; then
    pass 'rollback continues through sysctl and systemd after invalid identity snapshot'
    pass 'rollback rejects malformed NetworkManager snapshots before replaying profiles'
    pass 'rollback returns failure when an auxiliary snapshot cannot be restored'
  else
    fail 'rollback continues through sysctl and systemd after invalid identity snapshot'
    cat "$rollback_log" >&2
    cat "$WORK_DIR/rollback.out" >&2
  fi
fi

# DNS takeover must reject competing network/DNS managers before mutation.
network_guard_bin="$WORK_DIR/network-guard-bin"
network_guard_root="$WORK_DIR/network-guard-root"
mkdir -p "$network_guard_bin" "$network_guard_root"
cat >"$network_guard_bin/systemctl" <<'MOCK'
#!/usr/bin/env bash
if [[ "${1:-}" == list-units ]]; then
  case "${FAKE_ACTIVE_UNIT:-}" in
    dhcpcd@*.service | netctl@*.service | netctl-auto@*.service)
      echo "$FAKE_ACTIVE_UNIT"
      exit 0
      ;;
  esac
  exit 0
fi
if [[ "${1:-}" == is-active && "${2:-}" == --quiet ]]; then
  [[ "${3:-}" == "${FAKE_ACTIVE_UNIT:-}" ]] && exit 0
  if [[ "${3:-}" == NetworkManager.service && "${FAKE_NM_ACTIVE:-0}" == 1 ]]; then exit 0; fi
fi
exit 3
MOCK
chmod +x "$network_guard_bin/systemctl"
for manager in systemd-networkd.service dhcpcd.service connman.service; do
  if FAKE_ACTIVE_UNIT="$manager" PATH="$network_guard_bin:$PATH" bash -c '
    source "$1/moriarty.sh"; trap - EXIT; ROOT_PREFIX="$2"; SKIP_NETWORK=1; require_supported_dns_manager
  ' _ "$PROG_DIR" "$network_guard_root" >/dev/null 2>&1; then
    fail "DNS takeover rejects active $manager"
  else
    pass "DNS takeover rejects active $manager"
  fi
done
if FAKE_ACTIVE_UNIT=dhcpcd@enp9s0.service PATH="$network_guard_bin:$PATH" bash -c '
  source "$1/moriarty.sh"; trap - EXIT; ROOT_PREFIX="$2"; SKIP_NETWORK=1; require_supported_dns_manager
' _ "$PROG_DIR" "$network_guard_root" >/dev/null 2>&1; then
  fail 'DNS takeover rejects active dhcpcd template instances'
else
  pass 'DNS takeover rejects active dhcpcd template instances'
fi
mkdir -p "$network_guard_root/etc/iwd"
printf '[General]\nEnableNetworkConfiguration=true\n' >"$network_guard_root/etc/iwd/main.conf"
if FAKE_ACTIVE_UNIT=iwd.service PATH="$network_guard_bin:$PATH" bash -c '
  source "$1/moriarty.sh"; trap - EXIT; ROOT_PREFIX="$2"; SKIP_NETWORK=1; require_supported_dns_manager
' _ "$PROG_DIR" "$network_guard_root" >/dev/null 2>&1; then
  fail 'DNS takeover rejects iwd built-in network configuration'
else
  pass 'DNS takeover rejects iwd built-in network configuration'
fi
printf '[General]\nEnableNetworkConfiguration=false\n' >"$network_guard_root/etc/iwd/main.conf"
if FAKE_ACTIVE_UNIT=iwd.service PATH="$network_guard_bin:$PATH" bash -c '
  source "$1/moriarty.sh"; trap - EXIT; ROOT_PREFIX="$2"; SKIP_NETWORK=1; require_supported_dns_manager
' _ "$PROG_DIR" "$network_guard_root" >/dev/null 2>&1; then
  pass 'iwd remains compatible when built-in network configuration is disabled'
else
  fail 'iwd remains compatible when built-in network configuration is disabled'
fi
printf '[General] # section comment\nEnableNetworkConfiguration = TRUE # iwd owns DHCP and DNS\n' >"$network_guard_root/etc/iwd/main.conf"
if FAKE_ACTIVE_UNIT=iwd.service PATH="$network_guard_bin:$PATH" bash -c '
  source "$1/moriarty.sh"; trap - EXIT; ROOT_PREFIX="$2"; SKIP_NETWORK=1; require_supported_dns_manager
' _ "$PROG_DIR" "$network_guard_root" >/dev/null 2>&1; then
  fail 'iwd parser handles comments and case-insensitive true'
else
  pass 'iwd parser handles comments and case-insensitive true'
fi
printf '[General]\nEnableNetworkConfiguration=true\nEnableNetworkConfiguration=false\n' >"$network_guard_root/etc/iwd/main.conf"
if FAKE_ACTIVE_UNIT=iwd.service PATH="$network_guard_bin:$PATH" bash -c '
  source "$1/moriarty.sh"; trap - EXIT; ROOT_PREFIX="$2"; SKIP_NETWORK=1; require_supported_dns_manager
' _ "$PROG_DIR" "$network_guard_root" >/dev/null 2>&1; then
  pass 'iwd parser honors the last network-configuration setting'
else
  fail 'iwd parser honors the last network-configuration setting'
fi
if PATH="$network_guard_bin:$PATH" bash -c '
  source "$1/moriarty.sh"; trap - EXIT; ROOT_PREFIX="$2"; SKIP_NETWORK=0; require_supported_dns_manager
' _ "$PROG_DIR" "$network_guard_root" >/dev/null 2>&1; then
  fail 'DNS takeover requires active NetworkManager when network changes are enabled'
else
  pass 'DNS takeover requires active NetworkManager when network changes are enabled'
fi

# NetworkManager snapshots are private and published only after successful capture.
capture_bin="$WORK_DIR/capture-bin"
capture_backup="$WORK_DIR/capture-backup"
mkdir -p "$capture_bin" "$capture_backup"
cat >"$capture_bin/nmcli" <<'MOCK'
#!/usr/bin/env bash
if [[ "${1:-}" == -t ]]; then
  [[ "${FAKE_NM_LIST_FAIL:-0}" != 1 ]] || exit 1
  printf '%s\n' '11111111-1111-1111-1111-111111111111:802-3-ethernet'
elif [[ "${1:-}" == -g ]]; then
  case "${2:-}" in
    ipv4.ignore-auto-dns | ipv6.ignore-auto-dns) printf '%s\n' no ;;
    ipv4.method | ipv6.method) printf '%s\n' auto ;;
  esac
fi
MOCK
chmod +x "$capture_bin/nmcli"
if PATH="$capture_bin:$PATH" bash -c '
  source "$1/moriarty.sh"
  trap cleanup_temps EXIT
  BACKUP_DIR="$2"
  FORCE_PROFILE_IDENTITY=1
  capture_networkmanager_profiles
  capture_networkmanager_identity
  validate_networkmanager_snapshots
' _ "$PROG_DIR" "$capture_backup" &&
  [[ "$(stat -c %a "$capture_backup/networkmanager-profiles.tsv")" == 600 ]] &&
  [[ "$(stat -c %a "$capture_backup/networkmanager-identity.tsv")" == 600 ]] &&
  [[ -z "$(find "$capture_backup" -maxdepth 1 -name '.networkmanager-*' -print -quit)" ]]; then
  pass 'NetworkManager snapshots are private, validated and atomically published'
else
  fail 'NetworkManager snapshots are private, validated and atomically published'
fi
# Malformed data in unused NetworkManager profile fields must still be rejected.
extra_profile_backup="$WORK_DIR/networkmanager-extra-profile"
mkdir -p "$extra_profile_backup"
printf '%s\n' '11111111-1111-1111-1111-111111111111|OQ==|bm8=||bm8=|YXV0bw==|YXV0bw==|%%%' \
  >"$extra_profile_backup/networkmanager-profiles.tsv"
if bash -c '
  source "$1/moriarty.sh"; trap - EXIT; BACKUP_DIR="$2"; validate_networkmanager_snapshots
' _ "$PROG_DIR" "$extra_profile_backup" >/dev/null 2>&1; then
  fail 'NetworkManager validator rejects malformed extra profile fields'
else
  pass 'NetworkManager validator rejects malformed extra profile fields'
fi

capture_failed="$WORK_DIR/capture-failed"
mkdir -p "$capture_failed"
if FAKE_NM_LIST_FAIL=1 PATH="$capture_bin:$PATH" bash -c '
  source "$1/moriarty.sh"
  trap cleanup_temps EXIT
  BACKUP_DIR="$2"
  capture_networkmanager_profiles
' _ "$PROG_DIR" "$capture_failed" >/dev/null 2>&1; then
  fail 'failed NetworkManager capture leaves no partial snapshot'
elif [[ ! -e "$capture_failed/networkmanager-profiles.tsv" ]] &&
  [[ -z "$(find "$capture_failed" -maxdepth 1 -name '.networkmanager-*' -print -quit)" ]]; then
  pass 'failed NetworkManager capture leaves no partial snapshot'
else
  fail 'failed NetworkManager capture leaves no partial snapshot'
fi

# Captured snapshots are validated before dependency installation or host changes.
profile_capture_line=$(grep -n '^ *capture_networkmanager_profiles$' "$PROG_DIR/moriarty.sh" | tail -n1 | cut -d: -f1)
identity_capture_line=$(grep -n '^ *capture_networkmanager_identity$' "$PROG_DIR/moriarty.sh" | tail -n1 | cut -d: -f1)
snapshot_validation_line=$(grep -n 'validate_networkmanager_snapshots ||' "$PROG_DIR/moriarty.sh" | cut -d: -f1)
pacman_line_for_snapshots=$(grep -n 'pacman -S --needed --noconfirm' "$PROG_DIR/moriarty.sh" | cut -d: -f1)
if [[ -n "$profile_capture_line" && -n "$identity_capture_line" && -n "$snapshot_validation_line" && -n "$pacman_line_for_snapshots" &&
  "$profile_capture_line" -lt "$identity_capture_line" && "$identity_capture_line" -lt "$snapshot_validation_line" &&
  "$snapshot_validation_line" -lt "$pacman_line_for_snapshots" ]]; then
  pass 'captured NetworkManager snapshots are validated before dependency and host changes'
else
  fail 'captured NetworkManager snapshots are validated before dependency and host changes'
fi

service_capture_line=$(grep -n 'capture_service_state' "$PROG_DIR/moriarty.sh" | tail -n1 | cut -d: -f1)
metadata_preflight_line=$(grep -n 'verify_resolver_metadata "$dnscrypt_candidate"' "$PROG_DIR/moriarty.sh" | cut -d: -f1)
if [[ -n "$pacman_line_for_snapshots" && -n "$service_capture_line" && -n "$metadata_preflight_line" &&
  "$pacman_line_for_snapshots" -lt "$service_capture_line" && "$service_capture_line" -lt "$metadata_preflight_line" ]]; then
  pass 'systemd service state is captured after dependency installation and before DNS preflight'
else
  fail 'systemd service state is captured after dependency installation and before DNS preflight'
fi

# Apply and restore must share one lock.
apply_lock=$(grep -m1 '^LOCK_FILE=' "$PROG_DIR/moriarty.sh" | cut -d= -f2-)
restore_lock=$(grep -m1 '^LOCK_FILE=' "$PROG_DIR/moriarty-restore.sh" | cut -d= -f2-)
if [[ -n "$apply_lock" && "$apply_lock" == "$restore_lock" ]]; then
  pass 'apply and restore share the same lock file'
else
  fail 'apply and restore share the same lock file'
fi

# The transaction must start before BBR writes its persistent file.
bbr_line=$(grep -n 'ensure_bbr_module || true' "$PROG_DIR/moriarty.sh" | tail -1 | cut -d: -f1)
tx_line=$(grep -n 'CHANGES_STARTED=1' "$PROG_DIR/moriarty.sh" | head -1 | cut -d: -f1)
if [[ -n "$bbr_line" && -n "$tx_line" && "$tx_line" -lt "$bbr_line" ]]; then
  pass 'transaction starts before ensure_bbr_module'
else
  fail 'transaction starts before ensure_bbr_module'
fi

# Resolver metadata verification must fail closed.
resolver_fns=$(awk '
  /^(verify_resolver_metadata|resolver_metadata_ok)\(\) \{/ { capture = 1 }
  capture { print }
  capture && /^\}$/ { capture = 0 }
' "$PROG_DIR/moriarty.sh")
if grep -Fq 'metadata check skipped' <<<"$resolver_fns"; then
  fail 'resolver metadata verification fails closed'
elif ! grep -Fq "die 'DNS resolver metadata preflight failed" <<<"$resolver_fns"; then
  fail 'resolver metadata verification fails closed'
else
  pass 'resolver metadata verification fails closed'
fi

if grep -Fq 'packages+=(ufw iptables nftables)' "$PROG_DIR/moriarty.sh"; then
  pass 'firewall preflight installs the nftables inspection utility'
else
  fail 'firewall preflight installs the nftables inspection utility'
fi

if grep -Fq 'firewall: ufw + iptables + nftables' "$PROG_DIR/moriarty.sh"; then
  pass 'firewall dry-run lists all required packages'
else
  fail 'firewall dry-run lists all required packages'
fi

ufw_check_bin="$WORK_DIR/ufw-check-bin"
mkdir -p "$ufw_check_bin"
cat >"$ufw_check_bin/ufw" <<'MOCK'
#!/usr/bin/env bash
printf 'Status: active\n'
MOCK
chmod +x "$ufw_check_bin/ufw"
if PATH="$ufw_check_bin:$PATH" bash -c '
  source "$1/moriarty.sh"
  trap - EXIT
  detect_existing_ufw
  [[ "$FIREWALL_ALREADY_ACTIVE" == 1 ]]
' _ "$PROG_DIR"; then
  pass 'read-only check recognizes an already-active UFW installation'
else
  fail 'read-only check recognizes an already-active UFW installation'
fi

if grep -Fq 'timeout --kill-after=10s 300s pacman -S --needed --noconfirm "${packages[@]}"' "$PROG_DIR/moriarty.sh"; then
  pass 'pacman dependency installation has a hard 300-second timeout'
else
  fail 'pacman dependency installation has a hard 300-second timeout'
fi

dns_preflight_line=$(grep -n 'verify_resolver_metadata "$dnscrypt_candidate"' "$PROG_DIR/moriarty.sh" | cut -d: -f1)
transaction_line=$(grep -n 'CHANGES_STARTED=1' "$PROG_DIR/moriarty.sh" | tail -n1 | cut -d: -f1)
sysctl_apply_line=$(grep -n 'apply_sysctl_profile "$candidate"' "$PROG_DIR/moriarty.sh" | cut -d: -f1)
if [[ -n "$dns_preflight_line" && -n "$transaction_line" && -n "$sysctl_apply_line" &&
  "$dns_preflight_line" -lt "$transaction_line" && "$transaction_line" -lt "$sysctl_apply_line" ]]; then
  pass 'DNS metadata preflight completes before host configuration changes'
else
  fail 'DNS metadata preflight completes before host configuration changes'
fi

if grep -Fq 'cdn.jsdelivr.net/gh/DNSCrypt/dnscrypt-resolvers' "$PROG_DIR/moriarty.sh"; then
  pass 'resolver list includes the jsDelivr mirror'
else
  fail 'resolver list includes the jsDelivr mirror'
fi

# Minisign key follows the installed dnscrypt-proxy version.
for version_pair in '2.1.21 RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3' \
  '2.1.22 U0zhu61xblqoK2a1r2tjANyXlfw0R8D1n7ab3K3QIEjwnLgO2rvlBDCh'; do
  read -r fake_version expected_key <<<"$version_pair"
  got_key=$(FAKE_DNSCRYPT_VERSION="$fake_version" PATH="$check_bin:$PATH" bash -c '
    source "$1/moriarty.sh"
    trap - EXIT
    dnscrypt_minisign_key
  ' _ "$PROG_DIR" 2>/dev/null || true)
  if [[ "$got_key" == "$expected_key" ]]; then
    pass "minisign key for dnscrypt-proxy $fake_version"
  else
    fail "minisign key for dnscrypt-proxy $fake_version"
  fi
done

assert_exit 0 "$PROG_DIR/moriarty-restore.sh" --help
pass 'restore help exits 0'
assert_exit 0 "$PROG_DIR/moriarty-restore.sh" --list
pass 'restore list exits 0'

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  log 'Not root; skipping backup ownership and permission tests.'
  printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
  [[ "$FAIL" -eq 0 ]]
  exit
fi

# A held apply/restore lock must be detected before backup discovery or validation.
mkdir -p /run/lock
lock_ready="$WORK_DIR/restore-lock.ready"
flock -n /run/lock/moriarty.lock bash -c "touch '$lock_ready'; sleep 2" &
lock_pid=$!
for ((attempt = 0; attempt < 100; attempt++)); do
  [[ -e "$lock_ready" ]] && break
  sleep 0.02
done
restore_status=0
if [[ -e "$lock_ready" ]]; then
  "$PROG_DIR/moriarty-restore.sh" --yes >"$WORK_DIR/restore-locked.out" 2>&1 ||
    restore_status=$?
else
  restore_status=1
fi
wait "$lock_pid" || true
if ((restore_status != 0)) &&
  grep -q 'another Moriarty process' "$WORK_DIR/restore-locked.out" &&
  ! grep -q 'no valid backup directory found' "$WORK_DIR/restore-locked.out"; then
  pass 'restore acquires the lock before inspecting backup metadata'
else
  fail 'restore acquires the lock before inspecting backup metadata'
  log "lock_ready=$([[ -e "$lock_ready" ]] && printf yes || printf no) restore_status=$restore_status"
  cat "$WORK_DIR/restore-locked.out" >&2
fi

# Set up a synthetic, valid v2 backup.
backup=$(mktemp -d /root/moriarty-backup.TEST.XXXXXX)
chmod 0700 "$backup"
printf '# moriarty-manifest-v2\n' >"$backup/MANIFEST"
chmod 0600 "$backup/MANIFEST"
mkdir -p "$backup/etc/sysctl.d"
printf 'kernel.sysrq = 176\n' >"$backup/etc/sysctl.d/99-moriarty-hardening.conf"
chmod 0644 "$backup/etc/sysctl.d/99-moriarty-hardening.conf"
hash=$(sha256sum "$backup/etc/sysctl.d/99-moriarty-hardening.conf" | awk '{print $1}')
printf 'modified\t/etc/sysctl.d/99-moriarty-hardening.conf\t%s\n' "$hash" >>"$backup/MANIFEST"
chown root:root "$backup" "$backup/MANIFEST"
assert_exit 0 "$PROG_DIR/moriarty-restore.sh" --dry-run "$backup"
pass 'valid v2 manifest dry-run succeeds'

# UFW state is an auxiliary snapshot and must be validated before restore.
printf 'active\ninactive\n' >"$backup/ufw-state.tsv"
chmod 0600 "$backup/ufw-state.tsv"
if assert_exit 1 "$PROG_DIR/moriarty-restore.sh" --dry-run "$backup"; then
  pass 'restore rejects a multi-line UFW state snapshot'
else
  fail 'restore rejects a multi-line UFW state snapshot'
fi
rm -f "$backup/ufw-state.tsv"
ln -s /dev/null "$backup/ufw-state.tsv"
if assert_exit 1 "$PROG_DIR/moriarty-restore.sh" --dry-run "$backup"; then
  pass 'restore rejects a symlinked UFW state snapshot'
else
  fail 'restore rejects a symlinked UFW state snapshot'
fi
rm -f "$backup/ufw-state.tsv"

# Checksum mismatch is rejected.
cp "$backup/etc/sysctl.d/99-moriarty-hardening.conf" "$WORK_DIR/orig"
printf 'x' >>"$backup/etc/sysctl.d/99-moriarty-hardening.conf"
if assert_exit 1 "$PROG_DIR/moriarty-restore.sh" --dry-run "$backup"; then
  pass 'checksum mismatch is rejected'
else
  fail 'checksum mismatch is rejected'
fi
cp -p "$WORK_DIR/orig" "$backup/etc/sysctl.d/99-moriarty-hardening.conf"
hash=$(sha256sum "$backup/etc/sysctl.d/99-moriarty-hardening.conf" | awk '{print $1}')
# Rebuild manifest hash by replacing the last field.
awk -F '\t' -v OFS='\t' -v h="$hash" '
  $1 == "modified" && $2 == "/etc/sysctl.d/99-moriarty-hardening.conf" { $3 = h }
  { print }
' "$backup/MANIFEST" >"$WORK_DIR/MANIFEST.new"
cat "$WORK_DIR/MANIFEST.new" >"$backup/MANIFEST"

# Strict v2 manifest field validation.
manifest_snapshot="$WORK_DIR/MANIFEST.good"
cp "$backup/MANIFEST" "$manifest_snapshot"
restore_bad_manifest() {
  local label=$1 line=$2
  cp "$manifest_snapshot" "$backup/MANIFEST"
  printf '%s\n' "$line" >>"$backup/MANIFEST"
  if assert_exit 1 "$PROG_DIR/moriarty-restore.sh" --dry-run "$backup"; then
    pass "$label"
  else
    fail "$label"
  fi
}
restore_bad_manifest 'created entry requires - as checksum' \
  $'created\t/etc/NetworkManager/conf.d/90-dns-none.conf\tbogus'
restore_bad_manifest 'empty checksum column is rejected' \
  $'created\t/etc/NetworkManager/conf.d/90-dns-none.conf\t'
restore_bad_manifest 'extra manifest column is rejected' \
  $'modified\t/etc/sysctl.d/99-moriarty-hardening.conf\t'"$hash"$'\textra'
restore_bad_manifest 'duplicate manifest paths are rejected' \
  $'created\t/etc/sysctl.d/99-moriarty-hardening.conf\t-'

if ! compgen -G "$backup/.manifest.entries.*" >/dev/null; then
  pass 'validation failure leaves no manifest temp file'
else
  fail 'validation failure leaves no manifest temp file'
fi

cp "$manifest_snapshot" "$backup/MANIFEST"
mkdir -p "$backup/etc"
ln -sfn /run/systemd/resolve/stub-resolv.conf "$backup/etc/resolv.conf"
restore_bad_manifest 'invalid symlink base64 is rejected' \
  $'modified\t/etc/resolv.conf\tlink:not-base64!'
restore_bad_manifest 'altered symlink target is rejected' \
  $'modified\t/etc/resolv.conf\tlink:'"$(printf '/tmp/wrong' | base64 -w0)"

# Symlink checksum comparison must preserve trailing newlines in the target.
rm -f "$backup/etc/resolv.conf"
newline_target=$'/tmp/restore-target\n'
ln -s "$newline_target" "$backup/etc/resolv.conf"
link_checksum=$(readlink -- "$backup/etc/resolv.conf" | base64 -w0)
printf '# moriarty-manifest-v2\nmodified\t/etc/resolv.conf\tlink:%s\n' "$link_checksum" >"$backup/MANIFEST"
if assert_exit 0 "$PROG_DIR/moriarty-restore.sh" --dry-run "$backup"; then
  pass 'symlink checksum accepts a target ending in a newline'
else
  fail 'symlink checksum accepts a target ending in a newline'
fi
ln -sfn $'/tmp/restore-target\n\n' "$backup/etc/resolv.conf"
if assert_exit 1 "$PROG_DIR/moriarty-restore.sh" --dry-run "$backup"; then
  pass 'symlink checksum distinguishes different trailing newlines'
else
  fail 'symlink checksum distinguishes different trailing newlines'
fi
rm -f "$backup/etc/resolv.conf"
cp "$manifest_snapshot" "$backup/MANIFEST"

# Malicious manifest path is rejected.
bad_backup=$(mktemp -d /root/moriarty-backup.BAD.XXXXXX)
chmod 0700 "$bad_backup"
printf '# moriarty-manifest-v2\ncreated\t/etc/passwd\t-' >"$bad_backup/MANIFEST"
chmod 0600 "$bad_backup/MANIFEST"
chown root:root "$bad_backup" "$bad_backup/MANIFEST"
if assert_exit 1 "$PROG_DIR/moriarty-restore.sh" --dry-run "$bad_backup"; then
  pass 'disallowed manifest path is rejected'
else
  fail 'disallowed manifest path is rejected'
fi
rm -rf "$bad_backup"

# Symlinked backup directory is rejected.
link_backup=/root/moriarty-backup.LINK.XXXXXX
rm -rf "$link_backup"
ln -s "$backup" "$link_backup"
if assert_exit 1 "$PROG_DIR/moriarty-restore.sh" --dry-run "$link_backup"; then
  pass 'symlinked backup is rejected'
else
  fail 'symlinked backup is rejected'
fi
rm -f "$link_backup"

# World-readable backup is rejected.
chmod 0755 "$backup"
if assert_exit 1 "$PROG_DIR/moriarty-restore.sh" --dry-run "$backup"; then
  pass 'world-readable backup is rejected'
else
  fail 'world-readable backup is rejected'
fi
chmod 0700 "$backup"

# MORIARTY_ROOT must never fall back to real host backups.
isolated_empty_root=$(mktemp -d "$WORK_DIR/restore-empty-root.XXXXXX")
isolated_list=$(MORIARTY_ROOT="$isolated_empty_root" \
  "$PROG_DIR/moriarty-restore.sh" --list 2>&1)
if [[ "$isolated_list" != *"$backup"* ]]; then
  pass 'isolated restore listing never exposes host backups'
else
  fail 'isolated restore listing never exposes host backups'
fi
if MORIARTY_ROOT="$isolated_empty_root" \
  "$PROG_DIR/moriarty-restore.sh" --dry-run >"$WORK_DIR/restore-empty.out" 2>&1; then
  fail 'isolated restore refuses automatic host backup fallback'
else
  pass 'isolated restore refuses automatic host backup fallback'
fi
if MORIARTY_ROOT="$isolated_empty_root" \
  "$PROG_DIR/moriarty-restore.sh" --dry-run "$backup" >"$WORK_DIR/restore-host-explicit.out" 2>&1; then
  fail 'isolated restore rejects an explicit backup outside its root'
else
  pass 'isolated restore rejects an explicit backup outside its root'
fi
rm -rf "$isolated_empty_root"

# Real restore against an isolated root with mocked service tools.
restore_bin="$WORK_DIR/restore-bin"
restore_root=$(mktemp -d "$WORK_DIR/restore-root.XXXXXX")
mkdir -p "$restore_root/root"
restore_backup=$(mktemp -d "$restore_root/root/moriarty-backup.RESTORE.XXXXXX")
restore_log="$WORK_DIR/restore.log"
mkdir -p "$restore_bin"
for tool in systemctl nmcli sysctl; do
  cat >"$restore_bin/$tool" <<'MOCK'
#!/usr/bin/env bash
printf '%s %s\n' "${0##*/}" "$*" >>"$RESTORE_LOG"
if [[ "${1:-}" == is-enabled ]]; then
  printf '%s\n' "${FAKE_SYSTEMD_ENABLE_STATE:-enabled}"
  [[ "${FAKE_SYSTEMD_ENABLE_STATE:-enabled}" != masked ]] || exit 1
fi
if [[ "${0##*/}" == systemctl && "${1:-}" == is-active ]]; then
  [[ "${FAKE_SYSTEMD_ACTIVE_STATE:-active}" == active ]] && exit 0 || exit 3
fi
if [[ "${0##*/}" == systemctl && "${1:-}" == start &&
  "${FAKE_SYSTEMD_ENABLE_STATE:-}" == masked* &&
  "${FAKE_SYSTEMD_START_FAILS:-0}" == 1 ]]; then
  exit 1
fi
exit 0
MOCK
  chmod +x "$restore_bin/$tool"
done
cat >"$restore_bin/rm" <<'MOCK'
#!/usr/bin/env bash
printf 'rm %s\n' "$*" >>"$RESTORE_LOG"
exec /usr/bin/rm "$@"
MOCK
chmod +x "$restore_bin/rm"

chmod 0700 "$restore_backup"
mkdir -p \
  "$restore_backup/etc/avahi" \
  "$restore_backup/etc/NetworkManager/conf.d" \
  "$restore_backup/etc/dnscrypt-proxy" \
  "$restore_root/etc/avahi" \
  "$restore_root/etc/NetworkManager/conf.d" \
  "$restore_root/etc/sysctl.d"
printf 'original-avahi\n' >"$restore_backup/etc/avahi/avahi-daemon.conf"
chmod 0644 "$restore_backup/etc/avahi/avahi-daemon.conf"
printf 'original-dnscrypt-config\n' >"$restore_backup/etc/dnscrypt-proxy/dnscrypt-proxy.toml"
chmod 0600 "$restore_backup/etc/dnscrypt-proxy/dnscrypt-proxy.toml"
ln -s /run/systemd/resolve/stub-resolv.conf "$restore_backup/etc/resolv.conf"
printf 'changed-by-moriarty\n' >"$restore_root/etc/avahi/avahi-daemon.conf"
chmod 0600 "$restore_root/etc/avahi/avahi-daemon.conf"
printf 'nameserver 127.0.0.1\n' >"$restore_root/etc/resolv.conf"
printf '[main]\ndns=none\n' >"$restore_root/etc/NetworkManager/conf.d/90-dns-none.conf"
printf '# created by test\n' >"$restore_root/etc/sysctl.d/99-moriarty-hardening.conf"

{
  printf '# moriarty-manifest-v2\n'
  printf 'modified\t/etc/avahi/avahi-daemon.conf\t%s\n' \
    "$(sha256sum "$restore_backup/etc/avahi/avahi-daemon.conf" | awk '{print $1}')"
  printf 'modified\t/etc/dnscrypt-proxy/dnscrypt-proxy.toml\t%s\n' \
    "$(sha256sum "$restore_backup/etc/dnscrypt-proxy/dnscrypt-proxy.toml" | awk '{print $1}')"
  printf 'modified\t/etc/resolv.conf\tlink:%s\n' \
    "$(printf '%s\n' '/run/systemd/resolve/stub-resolv.conf' | base64 -w0)"
  printf 'created\t/etc/NetworkManager/conf.d/90-dns-none.conf\t-\n'
  printf 'created\t/etc/sysctl.d/99-moriarty-hardening.conf\t-\n'
} >"$restore_backup/MANIFEST"
chmod 0600 "$restore_backup/MANIFEST"

uuid=11111111-1111-1111-1111-111111111111
printf '%s|%s|%s|%s|%s|%s|%s|%s' \
  "$uuid" \
  "$(printf '9.9.9.9' | base64 -w0)" \
  "$(printf 'no' | base64 -w0)" \
  "$(printf '' | base64 -w0)" \
  "$(printf 'no' | base64 -w0)" \
  "$(printf 'auto' | base64 -w0)" \
  "$(printf 'auto' | base64 -w0)" \
  "" >"$restore_backup/networkmanager-profiles.tsv"
printf '%s|connection.stable-id|%s' "$uuid" "$(printf 'stable' | base64 -w0)" \
  >"$restore_backup/networkmanager-identity.tsv"
printf 'kernel.kptr_restrict\t%s' "$(printf '1' | base64 -w0)" \
  >"$restore_backup/sysctl-runtime.tsv"
printf 'dnscrypt-proxy.service\tenabled\tactive\t' \
  >"$restore_backup/systemd-units.tsv"
chmod 0600 "$restore_backup"/*.tsv
chown -R root:root "$restore_backup"
chmod 0710 "$restore_root/etc/avahi"

if FAKE_SYSTEMD_ENABLE_STATE=masked RESTORE_LOG="$restore_log" MORIARTY_ROOT="$restore_root" PATH="$restore_bin:$PATH" \
  "$PROG_DIR/moriarty-restore.sh" --yes \
  >"$WORK_DIR/restore-real.out" 2>&1; then
  pass 'real restore discovers its backup inside MORIARTY_ROOT and completes'
else
  fail 'real restore completes against an isolated root'
  cat "$WORK_DIR/restore-real.out" >&2
fi

if [[ "$(cat "$restore_root/etc/avahi/avahi-daemon.conf")" == 'original-avahi' ]]; then
  pass 'real restore restores regular file contents'
else
  fail 'real restore restores regular file contents'
fi

if [[ "$(stat -c '%a' "$restore_root/etc/avahi")" == '710' ]]; then
  pass 'restore preserves permissions on existing parent directories'
else
  fail 'restore preserves permissions on existing parent directories'
fi

if [[ "$(cat "$restore_root/etc/dnscrypt-proxy/dnscrypt-proxy.toml")" == 'original-dnscrypt-config' &&
"$(stat -c '%a' "$restore_root/etc/dnscrypt-proxy")" == '755' ]]; then
  pass 'restore creates missing parent directories with the expected mode'
else
  fail 'restore creates missing parent directories with the expected mode'
fi
if [[ -L "$restore_root/etc/resolv.conf" &&
  "$(readlink "$restore_root/etc/resolv.conf")" == '/run/systemd/resolve/stub-resolv.conf' ]]; then
  pass 'real restore restores symlinks without following them'
else
  fail 'real restore restores symlinks without following them'
fi
if [[ ! -e "$restore_root/etc/NetworkManager/conf.d/90-dns-none.conf" &&
  ! -e "$restore_root/etc/sysctl.d/99-moriarty-hardening.conf" ]]; then
  pass 'real restore removes files that did not exist before apply'
else
  fail 'real restore removes files that did not exist before apply'
fi

unmask_line=$(grep -n 'systemctl unmask dnscrypt-proxy.service' "$restore_log" | head -n1 | cut -d: -f1)
unmask_runtime_line=$(grep -n 'systemctl unmask --runtime dnscrypt-proxy.service' "$restore_log" | head -n1 | cut -d: -f1)
enable_line=$(grep -n 'systemctl enable dnscrypt-proxy.service' "$restore_log" | head -n1 | cut -d: -f1)
if [[ -n "$unmask_line" && -n "$unmask_runtime_line" && -n "$enable_line" &&
  "$unmask_line" -lt "$unmask_runtime_line" && "$unmask_runtime_line" -lt "$enable_line" ]]; then
  pass 'restore removes persistent and runtime masks before enabling a service'
else
  fail 'restore removes persistent and runtime masks before enabling a service'
fi

rm_sysctl_line=$(grep -n 'rm -f -- .*sysctl.d/99-moriarty-hardening.conf' "$restore_log" | cut -d: -f1)
rm_nm_line=$(grep -n 'rm -f -- .*NetworkManager/conf.d/90-dns-none.conf' "$restore_log" | cut -d: -f1)
if [[ -n "$rm_sysctl_line" && -n "$rm_nm_line" && "$rm_sysctl_line" -lt "$rm_nm_line" ]]; then
  pass 'restore removes created manifest entries in reverse order'
else
  fail 'restore removes created manifest entries in reverse order'
fi
if grep -q 'nmcli connection modify 11111111-1111-1111-1111-111111111111 ipv4.dns 9.9.9.9' "$restore_log" &&
  grep -q 'connection.stable-id stable' "$restore_log"; then
  pass 'real restore replays NetworkManager profile and identity values'
else
  fail 'real restore replays NetworkManager profile and identity values'
fi
if grep -q 'sysctl -w kernel.kptr_restrict=1' "$restore_log"; then
  pass 'real restore applies saved runtime sysctl values'
else
  fail 'real restore applies saved runtime sysctl values'
fi
if grep -q 'systemctl daemon-reload' "$restore_log" &&
  grep -q 'systemctl enable dnscrypt-proxy.service' "$restore_log" &&
  grep -q 'systemctl start dnscrypt-proxy.service' "$restore_log"; then
  pass 'real restore replays saved systemd unit states'
else
  fail 'real restore replays saved systemd unit states'
fi
if [[ -z "$(find "$restore_root" -name '.moriarty-restore.*' -print -quit)" ]] &&
  ! compgen -G "$restore_backup/.manifest.entries.*" >/dev/null; then
  pass 'real restore leaves no temporary files behind'
else
  fail 'real restore leaves no temporary files behind'
fi

# Restore must use the shared canonical Base64 validator, not a local copy.
if ! grep -Eq '(^|[[:space:]])valid_base64_field([[:space:]]|[(])' "$PROG_DIR/moriarty-restore.sh" &&
  grep -q 'restore_valid_base64_field "$encoded"' "$PROG_DIR/moriarty-restore.sh" &&
  grep -q 'restore_valid_base64_field "$fragment_b64"' "$PROG_DIR/moriarty-restore.sh"; then
  pass 'restore reuses the shared Base64 snapshot validator'
else
  fail 'restore reuses the shared Base64 snapshot validator'
fi

# A unit captured as not-found must be ignored by both systemd restore passes.
mkdir -p "$restore_root/root"
notfound_backup=$(mktemp -d "$restore_root/root/moriarty-backup.NOTFOUND.XXXXXX")
chmod 0700 "$notfound_backup"
printf '# moriarty-manifest-v2\n' >"$notfound_backup/MANIFEST"
printf 'avahi-daemon.service\tnot-found\tnot-found\n' >"$notfound_backup/systemd-units.tsv"
chmod 0600 "$notfound_backup/MANIFEST" "$notfound_backup/systemd-units.tsv"
: >"$restore_log"
if RESTORE_LOG="$restore_log" MORIARTY_ROOT="$restore_root" PATH="$restore_bin:$PATH" \
  "$PROG_DIR/moriarty-restore.sh" --yes "$notfound_backup" >"$WORK_DIR/restore-not-found.out" 2>&1 &&
  ! grep -Eq 'systemctl (disable|stop) avahi-daemon\.service' "$restore_log" &&
  ! grep -q 'could not disable missing avahi-daemon.service' "$WORK_DIR/restore-not-found.out"; then
  pass 'restore skips systemd operations for units captured as not-found'
else
  fail 'restore skips systemd operations for units captured as not-found'
  cat "$restore_log" >&2
  cat "$WORK_DIR/restore-not-found.out" >&2
fi

# Corrupt auxiliary state must be rejected before any manifest file is changed.
invalid_state_backup="$restore_root/root/moriarty-backup.INVALID"
mkdir -m 0700 "$invalid_state_backup"
mkdir -p "$invalid_state_backup/etc/avahi"
printf 'original-before-restore\n' >"$invalid_state_backup/etc/avahi/avahi-daemon.conf"
printf '# moriarty-manifest-v2\nmodified\t/etc/avahi/avahi-daemon.conf\t%s\n' \
  "$(sha256sum "$invalid_state_backup/etc/avahi/avahi-daemon.conf" | awk '{print $1}')" \
  >"$invalid_state_backup/MANIFEST"
chmod 0600 "$invalid_state_backup/MANIFEST"
printf '%s|connection.stable-id|%s\n' "$uuid" '%%%' >"$invalid_state_backup/networkmanager-identity.tsv"
chmod 0600 "$invalid_state_backup/networkmanager-identity.tsv"
printf 'must-not-change-before-validation\n' >"$restore_root/etc/avahi/avahi-daemon.conf"
if RESTORE_LOG="$restore_log" MORIARTY_ROOT="$restore_root" PATH="$restore_bin:$PATH" \
  "$PROG_DIR/moriarty-restore.sh" --yes "$invalid_state_backup" \
  >"$WORK_DIR/restore-invalid-state.out" 2>&1; then
  fail 'corrupt auxiliary snapshot is rejected before applying files'
else
  if [[ "$(cat "$restore_root/etc/avahi/avahi-daemon.conf")" == 'must-not-change-before-validation' ]] &&
    ! grep -q 'Restoring managed files:' "$WORK_DIR/restore-invalid-state.out"; then
    pass 'corrupt auxiliary snapshot is rejected before applying files'
  else
    fail 'corrupt auxiliary snapshot is rejected before applying files'
    cat "$WORK_DIR/restore-invalid-state.out" >&2
  fi
fi

# Invalid systemd states, incomplete rows and duplicate keys must be rejected before file changes.
rm -f "$invalid_state_backup/networkmanager-identity.tsv"
printf 'must-remain-unchanged\n' >"$restore_root/etc/avahi/avahi-daemon.conf"
printf 'dnscrypt-proxy.service\tenabled\tbogus\n' >"$invalid_state_backup/systemd-units.tsv"
chmod 0600 "$invalid_state_backup/systemd-units.tsv"
if RESTORE_LOG="$restore_log" MORIARTY_ROOT="$restore_root" PATH="$restore_bin:$PATH" "$PROG_DIR/moriarty-restore.sh" --yes "$invalid_state_backup" >"$WORK_DIR/restore-invalid-systemd.out" 2>&1; then
  fail 'invalid systemd snapshot state is rejected before applying files'
else
  if [[ "$(cat "$restore_root/etc/avahi/avahi-daemon.conf")" == 'must-remain-unchanged' ]] && ! grep -q 'Restoring managed files:' "$WORK_DIR/restore-invalid-systemd.out"; then
    pass 'invalid systemd snapshot state is rejected before applying files'
  else
    fail 'invalid systemd snapshot state is rejected before applying files'
    cat "$WORK_DIR/restore-invalid-systemd.out" >&2
  fi
fi
rm -f "$invalid_state_backup/systemd-units.tsv"
printf '%s|%s|%s|%s\n' "$uuid" "$(printf '9.9.9.9' | base64 -w0)" "$(printf 'no' | base64 -w0)" "$(printf '' | base64 -w0)" >"$invalid_state_backup/networkmanager-profiles.tsv"
chmod 0600 "$invalid_state_backup/networkmanager-profiles.tsv"
printf 'must-remain-unchanged\n' >"$restore_root/etc/avahi/avahi-daemon.conf"
if RESTORE_LOG="$restore_log" MORIARTY_ROOT="$restore_root" PATH="$restore_bin:$PATH" "$PROG_DIR/moriarty-restore.sh" --yes "$invalid_state_backup" >"$WORK_DIR/restore-incomplete-profile.out" 2>&1; then
  fail 'incomplete NetworkManager profile snapshot is rejected before applying files'
else
  if [[ "$(cat "$restore_root/etc/avahi/avahi-daemon.conf")" == 'must-remain-unchanged' ]] && ! grep -q 'Restoring managed files:' "$WORK_DIR/restore-incomplete-profile.out"; then
    pass 'incomplete NetworkManager profile snapshot is rejected before applying files'
  else
    fail 'incomplete NetworkManager profile snapshot is rejected before applying files'
    cat "$WORK_DIR/restore-incomplete-profile.out" >&2
  fi
fi
printf '%s|%s|%s|%s|%s|%s|%s|%s\n' "$uuid" "$(printf '9.9.9.9' | base64 -w0)" "$(printf 'bogus' | base64 -w0)" "$(printf '' | base64 -w0)" "$(printf 'no' | base64 -w0)" "$(printf 'auto' | base64 -w0)" "$(printf 'auto' | base64 -w0)" '' >"$invalid_state_backup/networkmanager-profiles.tsv"
chmod 0600 "$invalid_state_backup/networkmanager-profiles.tsv"
printf 'must-remain-unchanged\n' >"$restore_root/etc/avahi/avahi-daemon.conf"
if RESTORE_LOG="$restore_log" MORIARTY_ROOT="$restore_root" PATH="$restore_bin:$PATH" "$PROG_DIR/moriarty-restore.sh" --yes "$invalid_state_backup" >"$WORK_DIR/restore-invalid-profile-policy.out" 2>&1; then
  fail 'invalid NetworkManager DNS policy is rejected before applying files'
else
  if [[ "$(cat "$restore_root/etc/avahi/avahi-daemon.conf")" == 'must-remain-unchanged' ]] && ! grep -q 'Restoring managed files:' "$WORK_DIR/restore-invalid-profile-policy.out"; then
    pass 'invalid NetworkManager DNS policy is rejected before applying files'
  else
    fail 'invalid NetworkManager DNS policy is rejected before applying files'
    cat "$WORK_DIR/restore-invalid-profile-policy.out" >&2
  fi
fi

rm -f "$invalid_state_backup/networkmanager-profiles.tsv"
printf 'kernel.kptr_restrict\tMQ==\nkernel.kptr_restrict\tMQ==\n' >"$invalid_state_backup/sysctl-runtime.tsv"
chmod 0600 "$invalid_state_backup/sysctl-runtime.tsv"
printf 'must-remain-unchanged\n' >"$restore_root/etc/avahi/avahi-daemon.conf"
if RESTORE_LOG="$restore_log" MORIARTY_ROOT="$restore_root" PATH="$restore_bin:$PATH" "$PROG_DIR/moriarty-restore.sh" --yes "$invalid_state_backup" >"$WORK_DIR/restore-duplicate-sysctl.out" 2>&1; then
  fail 'duplicate runtime sysctl snapshot is rejected before applying files'
else
  if [[ "$(cat "$restore_root/etc/avahi/avahi-daemon.conf")" == 'must-remain-unchanged' ]] && ! grep -q 'Restoring managed files:' "$WORK_DIR/restore-duplicate-sysctl.out"; then
    pass 'duplicate runtime sysctl snapshot is rejected before applying files'
  else
    fail 'duplicate runtime sysctl snapshot is rejected before applying files'
    cat "$WORK_DIR/restore-duplicate-sysctl.out" >&2
  fi
fi

rm -f "$invalid_state_backup/sysctl-runtime.tsv"
printf 'dnscrypt-proxy.service\tmasked\tactive' >"$invalid_state_backup/systemd-units.tsv"
chmod 0600 "$invalid_state_backup/systemd-units.tsv"
: >"$restore_log"
if FAKE_SYSTEMD_ACTIVE_STATE=inactive RESTORE_LOG="$restore_log" MORIARTY_ROOT="$restore_root" PATH="$restore_bin:$PATH" "$PROG_DIR/moriarty-restore.sh" --yes "$invalid_state_backup" >"$WORK_DIR/restore-masked-active.out" 2>&1; then
  pass 'restore completes for a previously active masked unit'
else
  fail 'restore completes for a previously active masked unit'
  cat "$WORK_DIR/restore-masked-active.out" >&2
fi
start_line=$(grep -n 'systemctl start dnscrypt-proxy.service' "$restore_log" | head -n1 | cut -d: -f1)
mask_line=$(grep -n 'systemctl mask dnscrypt-proxy.service' "$restore_log" | head -n1 | cut -d: -f1)
if [[ -n "$start_line" && -n "$mask_line" && "$start_line" -lt "$mask_line" ]]; then
  pass 'restore starts an active unit before applying its mask'
else
  fail 'restore starts an active unit before applying its mask'
fi

# A unit masked while running is already active: restore must not warn
# about a failed start for it before re-applying the mask.
: >"$restore_log"
if FAKE_SYSTEMD_ENABLE_STATE=masked FAKE_SYSTEMD_ACTIVE_STATE=active \
  FAKE_SYSTEMD_START_FAILS=1 RESTORE_LOG="$restore_log" \
  MORIARTY_ROOT="$restore_root" PATH="$restore_bin:$PATH" \
  "$PROG_DIR/moriarty-restore.sh" --yes "$invalid_state_backup" \
  >"$WORK_DIR/restore-masked-active-running.out" 2>&1 &&
  ! grep -Fq 'could not start dnscrypt-proxy.service before restoring its mask' \
    "$WORK_DIR/restore-masked-active-running.out" &&
  grep -q 'systemctl mask dnscrypt-proxy.service' "$restore_log" &&
  ! grep -q 'systemctl start dnscrypt-proxy.service' "$restore_log"; then
  pass 'restore does not start an already-active masked unit before re-masking'
else
  fail 'restore does not start an already-active masked unit before re-masking'
  cat "$WORK_DIR/restore-masked-active-running.out" >&2
fi

# A dry-run restore reads the same manifest/snapshots an apply may still be
# writing, so it takes the shared lock and warns instead of validating a
# half-written backup when the lock cannot be acquired in time.
mkdir -p "$restore_root/run/lock"
: >"$restore_root/run/lock/moriarty.lock"
setsid flock -x "$restore_root/run/lock/moriarty.lock" sleep 10 &
lock_holder=$!
sleep 1
if MORIARTY_LOCK_TIMEOUT=1 MORIARTY_ROOT="$restore_root" \
  "$PROG_DIR/moriarty-restore.sh" --dry-run "$restore_backup" \
  >"$WORK_DIR/restore-dry-lock.out" 2>&1 &&
  grep -Fq 'could not acquire the shared Moriarty lock' \
    "$WORK_DIR/restore-dry-lock.out"; then
  pass 'restore dry-run warns when the shared lock is held by apply'
else
  fail 'restore dry-run warns when the shared lock is held by apply'
  cat "$WORK_DIR/restore-dry-lock.out" >&2
fi
kill -- -"$lock_holder" 2>/dev/null
wait "$lock_holder" 2>/dev/null || true

linked_unit_path="$WORK_DIR/linked-dnscrypt-proxy.socket"
printf '[Unit]\nDescription=Linked test unit\n' >"$linked_unit_path"
linked_unit_b64=$(printf '%s' "$linked_unit_path" | base64 -w0)
printf 'dnscrypt-proxy.socket\tlinked\tinactive\t%s' "$linked_unit_b64" >"$invalid_state_backup/systemd-units.tsv"
chmod 0600 "$invalid_state_backup/systemd-units.tsv"
: >"$restore_log"
if RESTORE_LOG="$restore_log" MORIARTY_ROOT="$restore_root" PATH="$restore_bin:$PATH" "$PROG_DIR/moriarty-restore.sh" --yes "$invalid_state_backup" >"$WORK_DIR/restore-linked-unit.out" 2>&1; then
  pass 'restore recreates a linked systemd unit from its saved source path'
else
  fail 'restore recreates a linked systemd unit from its saved source path'
  cat "$WORK_DIR/restore-linked-unit.out" >&2
fi
disable_line=$(grep -n 'systemctl disable dnscrypt-proxy.socket' "$restore_log" | head -n1 | cut -d: -f1)
link_line=$(grep -n "systemctl link $linked_unit_path" "$restore_log" | head -n1 | cut -d: -f1)
if [[ -n "$disable_line" && -n "$link_line" && "$disable_line" -lt "$link_line" ]]; then
  pass 'restore clears prior enablement before recreating a linked unit'
else
  fail 'restore clears prior enablement before recreating a linked unit'
fi

printf 'dnscrypt-proxy.socket\tlinked-runtime\tinactive\t%s' "$linked_unit_b64" >"$invalid_state_backup/systemd-units.tsv"
: >"$restore_log"
if RESTORE_LOG="$restore_log" MORIARTY_ROOT="$restore_root" PATH="$restore_bin:$PATH" "$PROG_DIR/moriarty-restore.sh" --yes "$invalid_state_backup" >"$WORK_DIR/restore-linked-runtime-unit.out" 2>&1; then
  pass 'restore recreates a runtime-linked systemd unit'
else
  fail 'restore recreates a runtime-linked systemd unit'
  cat "$WORK_DIR/restore-linked-runtime-unit.out" >&2
fi
if grep -q "systemctl link --runtime $linked_unit_path" "$restore_log"; then
  pass 'restore uses the runtime link scope for linked-runtime units'
else
  fail 'restore uses the runtime link scope for linked-runtime units'
fi

printf 'must-remain-unchanged\n' >"$restore_root/etc/avahi/avahi-daemon.conf"
printf 'dnscrypt-proxy.socket\tlinked\tinactive' >"$invalid_state_backup/systemd-units.tsv"
chmod 0600 "$invalid_state_backup/systemd-units.tsv"
if RESTORE_LOG="$restore_log" MORIARTY_ROOT="$restore_root" PATH="$restore_bin:$PATH" "$PROG_DIR/moriarty-restore.sh" --yes "$invalid_state_backup" >"$WORK_DIR/restore-linked-no-path.out" 2>&1; then
  fail 'legacy linked systemd snapshot without a source path is rejected'
else
  if [[ "$(cat "$restore_root/etc/avahi/avahi-daemon.conf")" == 'must-remain-unchanged' ]] &&
    ! grep -q 'Restoring managed files:' "$WORK_DIR/restore-linked-no-path.out"; then
    pass 'legacy linked systemd snapshot without a source path is rejected'
  else
    fail 'legacy linked systemd snapshot without a source path is rejected'
    cat "$WORK_DIR/restore-linked-no-path.out" >&2
  fi
fi

printf 'must-remain-unchanged\n' >"$restore_root/etc/avahi/avahi-daemon.conf"
if FAKE_SYSTEMD_ENABLE_STATE=linked RESTORE_LOG="$restore_log" MORIARTY_ROOT="$restore_root" PATH="$restore_bin:$PATH" "$PROG_DIR/moriarty-restore.sh" --yes "$invalid_state_backup" >"$WORK_DIR/restore-legacy-linked-unchanged.out" 2>&1; then
  if ! grep -q 'cannot restore linked state' "$WORK_DIR/restore-legacy-linked-unchanged.out"; then
    pass 'legacy linked snapshot remains usable when the unit is still linked'
  else
    fail 'legacy linked snapshot remains usable when the unit is still linked'
    cat "$WORK_DIR/restore-legacy-linked-unchanged.out" >&2
  fi
else
  fail 'legacy linked snapshot remains usable when the unit is still linked'
  cat "$WORK_DIR/restore-legacy-linked-unchanged.out" >&2
fi

rm -rf "$restore_root" "$restore_backup"
rm -rf "$backup"
printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
