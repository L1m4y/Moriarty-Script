#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Moriarty - host privacy/hardening profile for Arch Linux.
#
# Requires: systemd, NetworkManager (unless --skip-network), pacman,
# dnscrypt-proxy and bind (installed by the DNS phase unless --skip-dns).

set -Eeuo pipefail
IFS=$'\n\t'
export LC_ALL=C

PROG=${0##*/}
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=lib/restore-policy.sh
source "$SCRIPT_DIR/lib/restore-policy.sh"
VERSION='2.6.2'

PROFILE='balanced'
PERFORMANCE='none'
PERFORMANCE_NOTE=''
DRY_RUN=0
CHECK_ONLY=0
CHECK_RESOLVERS=0
AUDIT_NETWORK=0
AUDIT_SECURITY=0
AUDIT_TIME=0
AUDIT_FINGERPRINT=0
ENABLE_CHRONY_NTS=0
ENABLE_FIREWALL=0
FIREWALL_ALREADY_ACTIVE=0
SSH_PEER=''
SSH_PORT=''
ASSUME_YES=0
USE_COLOR=1
ROLLBACK_ON_ERROR=1
SKIP_MODULES=0
SKIP_NETWORK=0
SKIP_IDENTITY=0
SKIP_DNS=0
SKIP_AVAHI=0
SKIP_UFW=0
FORCE_PROFILE_DNS=0
FORCE_PROFILE_IDENTITY=0

BACKUP_DIR=''
MANIFEST=''
REPORT_FILE=''
CHANGES_STARTED=0
LOCK_FILE='/run/lock/moriarty.lock'

SYSCTL_APPLIED=0
SYSCTL_UNSUPPORTED=0
SYSCTL_REJECTED=0
SYSCTL_MISMATCH=0
SYSCTL_PENDING_REBOOT=0
SYSCTL_FAILURES=0
WARNINGS=0
CHECK_ERRORS=0
CHECK_WARNINGS=0
ROOT_PREFIX=''
if [[ -t 1 && -z ${NO_COLOR:-} ]]; then
  RED=$'\033[0;31m'
  GREEN=$'\033[0;32m'
  YELLOW=$'\033[1;33m'
  BOLD=$'\033[1m'
  RESET=$'\033[0m'
else
  RED=''
  GREEN=''
  YELLOW=''
  BOLD=''
  RESET=''
fi

# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
# shellcheck source=lib/network-audit.sh
source "$SCRIPT_DIR/lib/network-audit.sh"
# shellcheck source=lib/security-audit.sh
source "$SCRIPT_DIR/lib/security-audit.sh"
# shellcheck source=lib/time-audit.sh
source "$SCRIPT_DIR/lib/time-audit.sh"
# shellcheck source=lib/fingerprint-audit.sh
source "$SCRIPT_DIR/lib/fingerprint-audit.sh"
# shellcheck source=lib/network-controls.sh
source "$SCRIPT_DIR/lib/network-controls.sh"

section() { printf '\n%s== %s ==%s\n' "$BOLD" "$*" "$RESET"; }

usage() {
  cat <<EOF
$PROG $VERSION - privacy and host hardening for Arch Linux

Usage: sudo ./$PROG [options]

Profiles:
  --profile balanced   Default: strong hardening with live-media compatibility
  --profile strict     Adds kexec/panic hardening, disables SysRq, and blocks
                       squashfs/udf

Performance (opt-in, disabled by default):
  --performance none      Default: do not change qdisc, congestion control or
                          TCP tuning; remove Moriarty's previous tuning files
  --performance bbr       Set BBR congestion control and the fq qdisc when BBR
                          is available
  --performance balanced  Also raise tcp_max_syn_backlog and disable
                          tcp_slow_start_after_idle

Components (all enabled by default):
  --skip-modules       Do not write the modprobe blacklist
  --skip-network       Do not modify NetworkManager at all. With DNS enabled this
                       requires dns=none to already be effective; otherwise the
                       run stops before changing the resolver.
  --skip-identity      Do not change NetworkManager MAC/DHCP/IPv6 identity
                       (defaults and per-profile fields); DNS policy still applies
  --skip-dns           Do not install/configure dnscrypt-proxy, resolv.conf or
                       the NetworkManager DNS drop-in/profiles
  --skip-avahi         Do not change Avahi publishing
  --skip-ufw           Do not align /etc/ufw/sysctl.conf

Safety:
  --force-profile-dns       Also clear DNS on manual/static profiles
  --force-profile-identity  Set per-profile stable identity, not only defaults
  --no-rollback             Keep partial changes if a phase fails
  -n, --dry-run             Show planned operations without changing the system
  --check                   Audit the current state without changing anything
  --check-resolvers         Only re-verify pinned resolver metadata; exit
                            non-zero if it cannot be verified or no longer
                            satisfies the DNSSEC/no-log/no-filter filters
  --audit-network           Read-only audit of listening sockets, firewall
                            managers and the system DNS resolver path
  --audit-security          Read-only CPU microcode and Arch advisory audit
  --audit-time              Read-only time-sync and NTS authentication audit
  --audit-fingerprint       Read-only host TCP/IP fingerprint-surface audit
  --enable-chrony-nts       Opt in to authenticated NTS time via Chrony
  --enable-firewall         Opt in to a conservative UFW host firewall
  -y, --yes                 Do not ask for confirmation
      --no-color            Disable colored output
  -h, --help                Show this help and exit
  -V, --version             Show version and exit

A root-owned backup and a machine-readable report are created in
/root/moriarty-backup.*. Restore with:
  sudo ./moriarty-restore.sh [backup-directory]

Limitations: encrypted DNS hides the resolver, not the destination address or
TLS SNI. MAC rotation is not anonymity. The module policy blocks modprobe
autoloading only; built-in modules and manual insmod are out of scope.
EOF
}

normalize_ws() {
  printf '%s' "$1" | tr -s '[:space:]' ' ' | sed -E 's/^ //; s/ $//'
}

b64() { printf '%s' "$1" | base64 -w0; }
unb64() { printf '%s' "$1" | base64 -d; }

sha256_of() {
  sha256sum -- "$1" | awk '{print $1}'
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

report_section() {
  [[ -n "$REPORT_FILE" ]] || return 0
  printf '\n== %s ==\n' "$1" >>"$REPORT_FILE"
}

report_line() {
  local status=$1 message=$2
  [[ -n "$REPORT_FILE" ]] || return 0
  printf '[%s] %s\n' "$status" "$message" >>"$REPORT_FILE"
}

# Prepend the optional test root to a system path. ROOT_PREFIX is only set by
# --check when MORIARTY_ROOT is provided; apply never redirects system writes.
hostpath() {
  printf '%s%s' "$ROOT_PREFIX" "$1"
}

# --check reads a tree that apply/restore may be rewriting; take the shared
# counterpart of their exclusive lock so a timer-driven check never observes
# a half-applied transition. Best effort: a missing lock file (nothing was
# ever applied) or an acquisition timeout degrades to a warning.
prune_check_reports() {
  local dir=$1 keep=5 count=0 report_time report_path
  [[ -d "$dir" ]] || return 0
  while IFS=$'\t' read -r report_time report_path; do
    [[ -f "$report_path" && ! -L "$report_path" ]] || continue
    count=$((count + 1))
    ((count <= keep)) && continue
    rm -f -- "$report_path"
  done < <(find "$dir" -maxdepth 1 -type f -name 'moriarty-check-report.*' \
    -printf '%T@\t%p\n' 2>/dev/null | sort -nr)
}

acquire_check_lock() {
  local lock_file="${ROOT_PREFIX}${LOCK_FILE}" timeout=$1
  [[ -e "$lock_file" && -r "$lock_file" ]] || return 0
  exec 9<"$lock_file"
  flock -s -w "$timeout" 9 2>/dev/null ||
    warn 'could not acquire the shared Moriarty lock; --check will run without synchronization'
}

iwd_network_configuration_enabled() {
  local config
  config=$(hostpath /etc/iwd/main.conf)
  [[ -f "$config" ]] || return 1
  awk '
    {
      line=$0
      sub(/[[:space:]]*#.*/, "", line)
      if (line ~ /^[[:space:]]*\[General\][[:space:]]*$/) {
        general=1
        next
      }
      if (line ~ /^[[:space:]]*\[/) {
        general=0
        next
      }
      if (general && line ~ /^[[:space:]]*EnableNetworkConfiguration[[:space:]]*=/) {
        sub(/^[^=]*=/, "", line)
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
        value=tolower(line)
      }
    }
    END { exit !(value == "true" || value == "yes" || value == "1") }
  ' "$config"
}
has_active_network_manager_instance() {
  local active_units
  active_units=$(systemctl list-units --type=service --state=active --no-legend 'dhcpcd@*.service' 'netctl@*.service' 'netctl-auto@*.service' 2>/dev/null) || return 1
  [[ -n "$active_units" ]]
}

# DNS takeover is supported only when NetworkManager owns network configuration.
require_supported_dns_manager() {
  local unit
  for unit in systemd-networkd.service dhcpcd.service connman.service; do
    if systemctl is-active --quiet "$unit"; then
      die "$unit is active; stop the competing network manager or use --skip-dns"
    fi
  done
  if has_active_network_manager_instance; then
    die 'an active dhcpcd/netctl service instance is running; stop it or use --skip-dns'
  fi
  if systemctl is-active --quiet iwd.service && iwd_network_configuration_enabled; then
    die 'iwd has EnableNetworkConfiguration=true; disable its built-in network configuration or use --skip-dns'
  fi
  if ((!SKIP_NETWORK)) && ! systemctl is-active --quiet NetworkManager.service; then
    die 'NetworkManager.service is not active; use --skip-network only with a supported DNS configuration, or use --skip-dns'
  fi
}

record_status() {
  local status=$1 message=$2
  report_line "$status" "$message"
  case "$status" in
    applied) ;;
    info | warning | skipped | pending | pending-reboot | unsupported)
      if ((CHECK_ONLY)); then
        CHECK_WARNINGS=$((CHECK_WARNINGS + 1))
      fi
      warn "$message"
      ;;
    *)
      if ((CHECK_ONLY)); then
        CHECK_ERRORS=$((CHECK_ERRORS + 1))
      fi
      warn "$message"
      ;;
  esac
}

manifest_has() {
  local action=$1 path=$2
  [[ -f "$MANIFEST" ]] || return 1
  awk -F '\t' -v a="$action" -v p="$path" \
    '$1 == a && $2 == p { found=1 } END { exit !found }' "$MANIFEST"
}

backup_path() {
  local source=$1 relative target checksum
  allowed_path "$source" || die "refusing to back up unmanaged path: $source"
  ((DRY_RUN)) && return 0
  relative=${source#/}
  manifest_has modified "$source" && return 0
  manifest_has created "$source" && return 0
  target="$BACKUP_DIR/$relative"
  if [[ -L "$source" ]]; then
    install -d -m 0700 -- "$(dirname "$target")"
    cp -aT -- "$source" "$target" || die "could not back up symlink $source"
    checksum="link:$(readlink -- "$source" | base64 -w0)"
    printf 'modified\t%s\t%s\n' "$source" "$checksum" >>"$MANIFEST"
  elif [[ -f "$source" ]]; then
    install -d -m 0700 -- "$(dirname "$target")"
    cp -aT -- "$source" "$target" || die "could not back up $source"
    checksum=$(sha256_of "$target")
    printf 'modified\t%s\t%s\n' "$source" "$checksum" >>"$MANIFEST"
  elif [[ -e "$source" ]]; then
    die "refusing to back up non-regular path: $source"
  else
    printf 'created\t%s\t-\n' "$source" >>"$MANIFEST"
  fi
}

write_file() {
  local destination=$1 directory temporary
  [[ -z "${ROOT_PREFIX:-}" ]] ||
    die 'refusing to write managed files while MORIARTY_ROOT is set; apply paths must never honor a test root'
  directory=$(dirname "$destination")
  if ((DRY_RUN)); then
    printf '  [dry-run] would replace %s\n' "$destination"
    cat >/dev/null
    return 0
  fi
  install -d -m 0755 -- "$directory"
  temporary=$(mktemp "$directory/.${destination##*/}.moriarty.XXXXXX") ||
    die "cannot create temporary file for $destination"
  register_temp "$temporary"
  backup_path "$destination"
  if ! cat >"$temporary"; then
    rm -f -- "$temporary"
    die "cannot write temporary file for $destination"
  fi
  if [[ -f "$destination" && ! -L "$destination" ]]; then
    chmod --reference="$destination" "$temporary" ||
      die "cannot preserve mode of $destination"
    chown --reference="$destination" "$temporary" 2>/dev/null || true
  else
    chmod 0644 "$temporary"
  fi
  sync -- "$temporary" 2>/dev/null || true
  if ! mv -fT -- "$temporary" "$destination"; then
    rm -f -- "$temporary"
    die "cannot install $destination"
  fi
  sync -- "$directory" 2>/dev/null || true
}

remove_managed_path() {
  local path=$1
  [[ -z "${ROOT_PREFIX:-}" ]] ||
    die 'refusing to remove managed files while MORIARTY_ROOT is set; apply paths must never honor a test root'
  [[ -e "$path" || -L "$path" ]] || return 0
  backup_path "$path"
  if ((DRY_RUN)); then
    printf '  [dry-run] would remove %s\n' "$path"
  else
    rm -f -- "$path" || die "cannot remove $path"
  fi
}

restore_one_path() {
  local path=$1 relative saved
  ((DRY_RUN)) && return 0
  relative=${path#/}
  saved="$BACKUP_DIR/$relative"
  if manifest_has modified "$path"; then
    [[ -e "$saved" || -L "$saved" ]] || return 1
    install -d -m 0755 -- "$(dirname "$path")"
    cp -aT -- "$saved" "$path"
  elif manifest_has created "$path"; then
    rm -f -- "$path"
  fi
}

# ---------------------------------------------------------------------------
# Sysctl policy
# ---------------------------------------------------------------------------

build_sysctl_candidate() {
  local output=$1
  cat >"$output" <<'EOF'
# Moriarty: balanced hardening profile.
# Values are applied and verified individually; unsupported keys are omitted
# from the persistent file so that boot does not fail on older kernels.
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.printk = 3 3 3 3
kernel.yama.ptrace_scope = 1
# 2 blocks unprivileged BPF but stays reversible; 1 cannot be undone until reboot.
kernel.unprivileged_bpf_disabled = 2
kernel.io_uring_disabled = 1
vm.mmap_rnd_bits = 32
vm.mmap_rnd_compat_bits = 16
net.core.bpf_jit_harden = 2
dev.tty.ldisc_autoload = 0
vm.unprivileged_userfaultfd = 0
dev.tty.legacy_tiocsti = 0
fs.protected_fifos = 2
fs.protected_regular = 2
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.suid_dumpable = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
# arp_filter is intentionally not set: it is for multihoming/source routing.
# arp_ignore/arp_announce change ARP behaviour; see COMPATIBILITY.md.
net.ipv4.conf.all.arp_ignore = 1
net.ipv4.conf.all.arp_announce = 2
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_rfc1337 = 1
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv6.conf.all.use_tempaddr = 2
net.ipv6.conf.default.use_tempaddr = 2
EOF

  if [[ "$PROFILE" == 'strict' ]]; then
    cat >>"$output" <<'EOF'

# Strict-only settings.
# kexec_load_disabled is irreversible until reboot.
# Disabling SysRq removes emergency recovery shortcuts.
# oops_limit=1 (like panic_on_oops=1) turns a kernel Oops into a panic and
# panic=30 reboots after 30 seconds, trading crash diagnostics for recovery.
kernel.kexec_load_disabled = 1
kernel.perf_event_paranoid = 3
kernel.sysrq = 0
kernel.oops_limit = 1
kernel.panic = 30
EOF
  fi
}

ensure_bbr_module() {
  sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr && return 0
  modprobe tcp_bbr 2>/dev/null || return 1
  # Persist the module so the sysctl setting also applies on the next boot.
  write_file /etc/modules-load.d/99-moriarty-bbr.conf <<'EOF'
# Moriarty: load BBR so the persisted congestion-control setting works at boot.
tcp_bbr
EOF
}

bbr_module_installed() {
  local filename
  command -v modinfo >/dev/null 2>&1 || return 1
  filename=$(modinfo -F filename tcp_bbr 2>/dev/null) || return 1
  [[ -n "$filename" && "$filename" != '(builtin)' ]]
}

build_performance_candidate() {
  local output=$1
  PERFORMANCE_NOTE=''
  : >"$output"
  [[ "$PERFORMANCE" != 'none' ]] || return 0
  if ! sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr; then
    if bbr_module_installed; then
      if ((CHECK_ONLY)); then
        PERFORMANCE_NOTE='tcp_bbr is installed but not loaded; --check is read-only and will not load kernel modules'
      else
        PERFORMANCE_NOTE='tcp_bbr is installed but could not be loaded; performance settings will be skipped'
      fi
    else
      PERFORMANCE_NOTE='BBR is not available in the running kernel; no performance settings will be applied'
    fi
    ((CHECK_ONLY)) || warn "$PERFORMANCE_NOTE"
    return 0
  fi
  if [[ "$PERFORMANCE" == 'balanced' ]]; then
    cat >"$output" <<'EOF'
# Moriarty: opt-in network tuning, deliberately separate from security policy.
net.core.default_qdisc = fq
net.ipv4.tcp_max_syn_backlog = 8192
net.ipv4.tcp_slow_start_after_idle = 0
EOF
  else
    cat >"$output" <<'EOF'
# Moriarty: opt-in BBR profile, deliberately separate from security policy.
net.core.default_qdisc = fq
EOF
  fi
  printf '\nnet.ipv4.tcp_congestion_control = bbr\n' >>"$output"
}

# kernel.printk field 1 is console_loglevel. Boot options such as loglevel=0
# or Plymouth can lower it after sysctl runs; a lower
# value only prints less to the console, so accept field1 <= expected when
# fields 2-4 match exactly. Everything else requires an exact match.
expected_matches() {
  local key=$1 expected=$2 actual=$3
  if [[ "$key" == 'kernel.printk' ]]; then
    # IFS lacks spaces in this script, so split with an explicit
    # space/tab IFS instead of spawning awk once per field.
    local e1 e2 e3 e4 a1 a2 a3 a4 ne na
    local -a efields=() afields=()
    ne=$(normalize_ws "$expected")
    na=$(normalize_ws "$actual")
    IFS=$' \t' read -r -a efields <<<"$ne"
    IFS=$' \t' read -r -a afields <<<"$na"
    e1=${efields[0]:-}
    e2=${efields[1]:-}
    e3=${efields[2]:-}
    e4=${efields[3]:-}
    a1=${afields[0]:-}
    a2=${afields[1]:-}
    a3=${afields[2]:-}
    a4=${afields[3]:-}
    [[ -n ${a1:-} && -n ${a2:-} && -n ${a3:-} && -n ${a4:-} ]] || return 1
    [[ "$a2" == "$e2" && "$a3" == "$e3" && "$a4" == "$e4" ]] || return 1
    [[ "$a1" =~ ^[0-9]+$ && "$e1" =~ ^[0-9]+$ ]] || return 1
    ((10#$a1 <= 10#$e1))
    return
  fi
  [[ "$(normalize_ws "$actual")" == "$(normalize_ws "$expected")" ]]
}

sysctl_unreadable() {
  local key=$1 path
  path="/proc/sys/${key//./\/}"
  [[ -e "$path" && ! -r "$path" ]]
}

is_mandatory_sysctl() {
  case "$1" in
    kernel.kptr_restrict | kernel.dmesg_restrict | kernel.printk | kernel.sysrq | \
      fs.protected_fifos | fs.protected_regular | fs.protected_symlinks | \
      fs.protected_hardlinks | fs.suid_dumpable | \
      net.ipv4.conf.all.accept_redirects | net.ipv4.conf.default.accept_redirects | \
      net.ipv4.conf.all.secure_redirects | net.ipv4.conf.default.secure_redirects | \
      net.ipv4.conf.all.send_redirects | net.ipv4.conf.default.send_redirects | \
      net.ipv4.conf.all.accept_source_route | net.ipv4.conf.default.accept_source_route | \
      net.ipv4.conf.all.log_martians | net.ipv4.conf.default.log_martians | \
      net.ipv4.conf.all.rp_filter | net.ipv4.conf.default.rp_filter | \
      net.ipv4.tcp_syncookies)
      return 0
      ;;
    *) return 1 ;;
  esac
}

capture_sysctl_state() {
  local candidate=$1 performance=$2 key value encoded
  local -A seen=()
  : >"$BACKUP_DIR/sysctl-runtime.tsv"
  chmod 0600 "$BACKUP_DIR/sysctl-runtime.tsv"
  for source in "$candidate" "$performance"; do
    while IFS='=' read -r key value; do
      key=$(printf '%s' "$key" | tr -d '[:space:]')
      [[ -n "$key" && "$key" != \#* ]] || continue
      [[ -z ${seen[$key]:-} ]] || continue
      seen[$key]=1
      if value=$(sysctl -n "$key" 2>/dev/null); then
        encoded=$(printf '%s' "$value" | base64 -w0)
        printf '%s\t%s\n' "$key" "$encoded" >>"$BACKUP_DIR/sysctl-runtime.tsv"
      fi
    done <"$source"
  done
  for key in \
    net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter \
    net.ipv4.conf.all.log_martians net.ipv4.conf.default.log_martians; do
    [[ -z ${seen[$key]:-} ]] || continue
    seen[$key]=1
    if value=$(sysctl -n "$key" 2>/dev/null); then
      encoded=$(printf '%s' "$value" | base64 -w0)
      printf '%s\t%s\n' "$key" "$encoded" >>"$BACKUP_DIR/sysctl-runtime.tsv"
    fi
  done
}

bpf_lock_dropins() {
  local dir path
  for dir in /etc/sysctl.d /run/sysctl.d /usr/lib/sysctl.d; do
    dir=$(hostpath "$dir")
    for path in "$dir"/*.conf; do
      [[ -f "$path" && ! -L "$path" ]] || continue
      [[ "${path##*/}" == '99-moriarty-hardening.conf' ]] && continue
      if grep -Eq '^[[:space:]]*kernel\.unprivileged_bpf_disabled[[:space:]]*=[[:space:]]*1([[:space:]]*(#.*)?)?$' \
        "$path" 2>/dev/null; then
        printf '%s\n' "$path"
      fi
    done
  done
}

bpf_lock_dropin_summary() {
  bpf_lock_dropins | awk 'NR > 1 { printf ", " } { printf "%s", $0 }'
}

apply_sysctl_profile() {
  local candidate=$1 destination=$2 label=$3
  local line key expected current actual temporary pinning pinning_suffix
  temporary=$(mktemp "$BACKUP_DIR/sysctl-filtered.XXXXXX")
  register_temp "$temporary"
  report_section "$label"
  while IFS= read -r line; do
    [[ "$line" =~ ^[[:space:]]*# ]] && continue
    [[ "$line" =~ ^[[:space:]]*$ ]] && continue
    key=${line%%=*}
    expected=${line#*=}
    key=$(printf '%s' "$key" | tr -d '[:space:]')
    expected=$(printf '%s' "$expected" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')
    if ! current=$(sysctl -n "$key" 2>/dev/null); then
      record_status 'unsupported' "$key is not present in this kernel"
      SYSCTL_UNSUPPORTED=$((SYSCTL_UNSUPPORTED + 1))
      if is_mandatory_sysctl "$key"; then
        SYSCTL_FAILURES=$((SYSCTL_FAILURES + 1))
      fi
      continue
    fi
    if expected_matches "$key" "$expected" "$current"; then
      report_line 'applied' "$key = $expected (already set)"
      printf '%s = %s\n' "$key" "$expected" >>"$temporary"
      continue
    fi
    if sysctl -w "$key=$expected" >/dev/null 2>&1; then
      actual=$(sysctl -n "$key" 2>/dev/null || true)
      printf '%s = %s\n' "$key" "$expected" >>"$temporary"
      if ! expected_matches "$key" "$expected" "$actual"; then
        # The post-load verification counts the mismatch after sysctl --system.
        report_line 'mismatch' "$key expected '$expected', kernel reports '$actual'"
      fi
    else
      if [[ "$key" == 'kernel.unprivileged_bpf_disabled' && "$expected" == '2' && "$current" == '1' ]]; then
        # 1 is locked until reboot: persist 2 so the next boot applies it,
        # unless an earlier drop-in keeps pinning 1 (then rebooting alone
        # changes nothing while that file remains).
        pinning=$(bpf_lock_dropin_summary)
        pinning_suffix=''
        [[ -z "$pinning" ]] ||
          pinning_suffix="; pinning drop-in(s): $pinning (a reboot alone will not clear this while they remain)"
        warn "$key is 1 and cannot change until reboot; 2 will apply at the next boot$pinning_suffix"
        report_line 'pending-reboot' "$key = $expected is scheduled for the next boot$pinning_suffix"
        SYSCTL_PENDING_REBOOT=$((SYSCTL_PENDING_REBOOT + 1))
        printf '%s = %s\n' "$key" "$expected" >>"$temporary"
      else
        record_status 'rejected' "$key = $expected was rejected by the kernel"
      fi
      SYSCTL_REJECTED=$((SYSCTL_REJECTED + 1))
      if is_mandatory_sysctl "$key"; then
        SYSCTL_FAILURES=$((SYSCTL_FAILURES + 1))
      fi
    fi
  done <"$candidate"

  if [[ -s "$temporary" ]]; then
    write_file "$destination" <"$temporary"
  else
    warn "no applicable settings for $label"
  fi
  rm -f -- "$temporary"
}

apply_performance_profile() {
  local candidate=$1 destination=$2
  write_file "$destination" <"$candidate"
}

load_and_verify_sysctl() {
  local log line key expected actual path failed_key pinning pinning_suffix
  local -a bad_keys=()
  report_section 'sysctl load'

  # Other providers (e.g. external sysctl drop-ins) may pin
  # unprivileged_bpf_disabled=1. Applied before Moriarty's file at boot, that
  # locks the key to 1 for the boot, so Moriarty's 2 cannot take effect until
  # that other file changes. Report the conflict instead of blaming our file.
  while IFS= read -r path; do
    warn "$path pins kernel.unprivileged_bpf_disabled=1 and may override Moriarty's 2 at boot"
    report_line 'warning' "$path pins kernel.unprivileged_bpf_disabled=1; Moriarty's 2 may stay pending until that file changes"
  done < <(bpf_lock_dropins)

  # Test each Moriarty file on its own. (Attributing a global
  # `sysctl --system` failure by grepping for our basename always matches the
  # "* Applying ..." line, so foreign errors looked like ours.)
  for path in "$@"; do
    log=$(mktemp /tmp/moriarty-sysctl.XXXXXX)
    register_temp "$log"
    if ! sysctl -p "$path" >"$log" 2>&1; then
      bad_keys=()
      while IFS= read -r line; do
        if [[ "$line" =~ setting\ key\ \"([^\"]+)\" ]]; then
          bad_keys+=("${BASH_REMATCH[1]}")
        fi
      done <"$log"
      actual=$(sysctl -n kernel.unprivileged_bpf_disabled 2>/dev/null || true)
      local tolerated=1
      ((${#bad_keys[@]} > 0)) || tolerated=0
      for failed_key in "${bad_keys[@]}"; do
        if [[ "$failed_key" == 'kernel.unprivileged_bpf_disabled' && "$actual" == '1' ]] &&
          grep -Eq '^[[:space:]]*kernel\.unprivileged_bpf_disabled[[:space:]]*=[[:space:]]*2[[:space:]]*$' "$path"; then
          continue
        fi
        tolerated=0
      done
      if ((tolerated)); then
        pinning=$(bpf_lock_dropin_summary)
        pinning_suffix=''
        [[ -z "$pinning" ]] ||
          pinning_suffix="; pinning drop-in(s): $pinning (a reboot alone will not clear this while they remain)"
        warn "$path: kernel.unprivileged_bpf_disabled stays 1 until reboot; 2 is persisted$pinning_suffix"
        report_line 'pending-reboot' "kernel.unprivileged_bpf_disabled = 2 is scheduled for the next boot$pinning_suffix"
      else
        cat "$log" >&2
        rm -f -- "$log"
        die "sysctl rejected $path"
      fi
    fi
    rm -f -- "$log"
  done

  # Best-effort full reload so other providers settle; the per-key
  # verification below decides success, not --system's exit code.
  log=$(mktemp /tmp/moriarty-sysctl.XXXXXX)
  register_temp "$log"
  if ! sysctl --system >"$log" 2>&1; then
    warn 'sysctl --system reported errors in files not owned by Moriarty; see report'
    while IFS= read -r line; do
      [[ "$line" == sysctl:* ]] || continue
      report_line 'warning' "sysctl --system: $line"
      printf '%s\n' "$line" >&2
    done <"$log"
  fi
  rm -f -- "$log"

  for path in "$@"; do
    while IFS='=' read -r key expected; do
      key=$(printf '%s' "$key" | tr -d '[:space:]')
      [[ -n "$key" && "$key" != \#* ]] || continue
      expected=$(printf '%s' "$expected" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')
      actual=$(sysctl -n "$key" 2>/dev/null || true)
      if [[ -z "$actual" ]] && sysctl_unreadable "$key"; then
        record_status 'warning' "$key exists but cannot be read without root; re-run with sudo to verify"
        continue
      fi
      if [[ -z "$actual" ]]; then
        record_status 'unsupported' "$key is not present after loading the profile"
        SYSCTL_UNSUPPORTED=$((SYSCTL_UNSUPPORTED + 1))
        if is_mandatory_sysctl "$key"; then
          SYSCTL_FAILURES=$((SYSCTL_FAILURES + 1))
        fi
        continue
      fi
      if ! expected_matches "$key" "$expected" "$actual"; then
        if [[ "$key" == 'kernel.unprivileged_bpf_disabled' && "$expected" == '2' && "$actual" == '1' ]]; then
          pinning=$(bpf_lock_dropin_summary)
          pinning_suffix=''
          [[ -z "$pinning" ]] ||
            pinning_suffix="; pinning drop-in(s): $pinning (a reboot alone will not clear this while they remain)"
          report_line 'pending-reboot' "$key stays 1 until reboot; 2 applies on the next boot$pinning_suffix"
          SYSCTL_PENDING_REBOOT=$((SYSCTL_PENDING_REBOOT + 1))
        else
          record_status 'mismatch' "$key was overridden after sysctl --system (expected '$expected', got '$actual')"
          SYSCTL_MISMATCH=$((SYSCTL_MISMATCH + 1))
          if is_mandatory_sysctl "$key"; then
            SYSCTL_FAILURES=$((SYSCTL_FAILURES + 1))
          fi
        fi
      else
        report_line 'applied' "$key = $expected"
        SYSCTL_APPLIED=$((SYSCTL_APPLIED + 1))
      fi
    done <"$path"
  done

  ((SYSCTL_FAILURES == 0)) ||
    die "mandatory sysctl settings failed; review $REPORT_FILE"
  ok 'sysctl profile applied and verified'
}

check_sysctl_candidate() {
  local candidate=$1 label=${2:-hardening} line key expected actual pinning pinning_suffix
  report_section "sysctl audit: $label"
  while IFS= read -r line; do
    [[ "$line" =~ ^[[:space:]]*# ]] && continue
    [[ "$line" =~ ^[[:space:]]*$ ]] && continue
    key=${line%%=*}
    expected=${line#*=}
    key=$(printf '%s' "$key" | tr -d '[:space:]')
    expected=$(printf '%s' "$expected" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')
    if ! actual=$(sysctl -n "$key" 2>/dev/null); then
      if sysctl_unreadable "$key"; then
        record_status 'warning' "$key exists but cannot be read without root; re-run --check with sudo for a complete result"
        continue
      fi
      record_status 'unsupported' "$key is not present in this kernel"
      SYSCTL_UNSUPPORTED=$((SYSCTL_UNSUPPORTED + 1))
      if is_mandatory_sysctl "$key"; then
        SYSCTL_FAILURES=$((SYSCTL_FAILURES + 1))
      fi
      continue
    fi
    if expected_matches "$key" "$expected" "$actual"; then
      report_line 'applied' "$key = $expected"
      SYSCTL_APPLIED=$((SYSCTL_APPLIED + 1))
    else
      record_status 'mismatch' "$key expected '$expected', current value '$actual'"
      SYSCTL_MISMATCH=$((SYSCTL_MISMATCH + 1))
      if is_mandatory_sysctl "$key"; then
        SYSCTL_FAILURES=$((SYSCTL_FAILURES + 1))
      fi
    fi
  done <"$candidate"
}

# ---------------------------------------------------------------------------
# Module policy
# ---------------------------------------------------------------------------

module_list() {
  cat <<'EOF'
dccp
sctp
rds
tipc
n-hdlc
ax25
netrom
x25
rose
decnet
econet
af_802154
ipx
appletalk
psnap
p8023
p8022
can
atm
cramfs
freevxfs
jffs2
hfs
hfsplus
vivid
EOF
  if [[ "$PROFILE" == 'strict' ]]; then
    printf '%s\n' squashfs udf
  fi
}

write_module_policy() {
  local destination=$1 module temporary
  temporary=$(mktemp "$BACKUP_DIR/modules.XXXXXX")
  register_temp "$temporary"
  {
    printf '%s\n' \
      '# Moriarty: prevents normal modprobe loading of rarely used protocols/filesystems.' \
      '# This does not unload modules already in use, block built-in features, or' \
      '# prevent a privileged manual insmod. Full effect requires a reboot.'
    while IFS= read -r module; do
      printf 'install %s /bin/false\n' "$module"
    done < <(module_list)
  } >"$temporary"
  write_file "$destination" <"$temporary"
  rm -f -- "$temporary"
}

verify_module_policy() {
  local destination=$1 module output rc
  report_section 'module policy'
  if [[ ! -f "$destination" ]]; then
    record_status 'missing' "$destination is missing"
    return 0
  fi
  while IFS= read -r module; do
    set +e
    output=$(modprobe -n -v "$module" 2>&1)
    rc=$?
    set -e
    if grep -Fq 'install /bin/false' <<<"$output"; then
      report_line 'applied' "modprobe rule active for $module"
    elif grep -Eq '^[[:space:]]*builtin[[:space:]]+' <<<"$output"; then
      report_line 'unsupported' "module $module is built in; modprobe rules cannot block it"
    elif grep -Fq 'not found' <<<"$output"; then
      report_line 'unsupported' "module $module is not available on this kernel"
    elif [[ "$rc" -ne 0 ]]; then
      report_line 'unsupported' "module $module cannot be inspected (modprobe exit $rc)"
    elif [[ -z "$output" ]]; then
      report_line 'unsupported' "module $module is built in; modprobe rules cannot block it"
    else
      record_status 'mismatch' "module $module is not blocked by the expected modprobe rule"
    fi
  done < <(module_list)
}

# ---------------------------------------------------------------------------
# NetworkManager
# ---------------------------------------------------------------------------

nm_value() {
  local uuid=$1 field=$2 value
  value=$(LC_ALL=C nmcli -g "$field" connection show "$uuid" 2>/dev/null || true)
  printf '%s' "$value" | tr '\n' ' ' | sed -E 's/[[:space:]]+/ /g; s/^ //; s/ $//'
}

# Print the effective main.dns value from the merged NetworkManager config.
# Returns 0 with a value, 1 when main.dns is not set, 2 when --print-config fails,
# and 3 when NetworkManager is not installed.
nm_effective_dns() {
  local output value
  command -v NetworkManager >/dev/null 2>&1 || return 3
  output=$(NetworkManager --print-config 2>/dev/null) || return 2
  value=$(awk '
    BEGIN { section = ""; value = "" }
    /^[[:space:]]*\[[^]]+\][[:space:]]*$/ {
      section = tolower($0)
      gsub(/^[[:space:]]*\[|\][[:space:]]*$/, "", section)
      next
    }
    section == "main" && $0 ~ /^[[:space:]]*dns[[:space:]]*=/ {
      line = $0
      sub(/^[^=]*=/, "", line)
      sub(/[[:space:]]*(#.*)?$/, "", line)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
      value = tolower(line)
    }
    END {
      if (value == "") exit 1
      print value
    }
  ' <<<"$output") || return 1
  printf '%s\n' "$value"
}

# Fail before changing the resolver when NetworkManager is allowed to manage
# /etc/resolv.conf and Moriarty cannot guarantee dns=none is effective.
require_effective_dns_none() {
  local effective rc=0
  effective=$(nm_effective_dns) || rc=$?
  case "$rc" in
    0)
      if [[ "$effective" == 'none' ]]; then
        return 0
      fi
      die "NetworkManager effective main.dns is '$effective', not 'none'. Use --skip-identity so Moriarty can install the DNS drop-in, configure dns=none manually, or use --skip-dns."
      ;;
    1)
      die 'NetworkManager merged configuration does not set main.dns=none. Use --skip-identity so Moriarty can install the DNS drop-in, configure dns=none manually, or use --skip-dns.'
      ;;
    2)
      die 'NetworkManager --print-config failed; cannot verify that dns=none is effective. Use --skip-identity, configure it manually, or use --skip-dns.'
      ;;
    3)
      return 0
      ;;
  esac
}

capture_networkmanager_profiles() {
  local temporary listing uuid type dns4 ignore4 dns6 ignore6 method4 method6 eap
  temporary=$(mktemp "$BACKUP_DIR/.networkmanager-profiles.XXXXXX") ||
    die 'cannot create temporary NetworkManager profile snapshot'
  register_temp "$temporary"
  chmod 0600 "$temporary"
  listing=$(LC_ALL=C nmcli -t -f UUID,TYPE connection show 2>/dev/null) ||
    die 'cannot enumerate NetworkManager profiles'
  while IFS=: read -r uuid type; do
    [[ "$type" == '802-3-ethernet' || "$type" == '802-11-wireless' ]] || continue
    [[ "$uuid" =~ ^[0-9a-fA-F-]{36}$ ]] || continue
    dns4=$(nm_value "$uuid" ipv4.dns)
    ignore4=$(nm_value "$uuid" ipv4.ignore-auto-dns)
    dns6=$(nm_value "$uuid" ipv6.dns)
    ignore6=$(nm_value "$uuid" ipv6.ignore-auto-dns)
    method4=$(nm_value "$uuid" ipv4.method)
    method6=$(nm_value "$uuid" ipv6.method)
    eap=$(nm_value "$uuid" 802-1x.eap)
    printf '%s|%s|%s|%s|%s|%s|%s|%s\n' \
      "$uuid" "$(b64 "$dns4")" "$(b64 "$ignore4")" "$(b64 "$dns6")" \
      "$(b64 "$ignore6")" "$(b64 "$method4")" "$(b64 "$method6")" "$(b64 "$eap")" \
      >>"$temporary"
  done <<<"$listing"
  mv -fT -- "$temporary" "$BACKUP_DIR/networkmanager-profiles.tsv" ||
    die 'cannot publish complete NetworkManager profile snapshot'
}
capture_networkmanager_identity() {
  local temporary listing uuid type field value
  local -a base_fields=(
    connection.stable-id
    ipv4.dhcp-client-id
    ipv4.dhcp-send-hostname
    ipv6.dhcp-send-hostname
    ipv6.dhcp-duid
    ipv6.addr-gen-mode
    ipv6.ip6-privacy
  )
  local -a fields=()
  temporary=$(mktemp "$BACKUP_DIR/.networkmanager-identity.XXXXXX") ||
    die 'cannot create temporary NetworkManager identity snapshot'
  register_temp "$temporary"
  chmod 0600 "$temporary"
  if ! ((FORCE_PROFILE_IDENTITY)); then
    mv -fT -- "$temporary" "$BACKUP_DIR/networkmanager-identity.tsv" ||
      die 'cannot publish empty NetworkManager identity snapshot'
    return 0
  fi
  listing=$(LC_ALL=C nmcli -t -f UUID,TYPE connection show 2>/dev/null) ||
    die 'cannot enumerate NetworkManager profiles'
  while IFS=: read -r uuid type; do
    [[ "$type" == '802-3-ethernet' || "$type" == '802-11-wireless' ]] || continue
    [[ "$uuid" =~ ^[0-9a-fA-F-]{36}$ ]] || continue
    fields=("${base_fields[@]}")
    case "$type" in
      802-3-ethernet) fields+=(ethernet.cloned-mac-address) ;;
      802-11-wireless) fields+=(wifi.cloned-mac-address) ;;
    esac
    for field in "${fields[@]}"; do
      value=$(nm_value "$uuid" "$field")
      printf '%s|%s|%s\n' "$uuid" "$field" "$(b64 "$value")" >>"$temporary"
    done
  done <<<"$listing"
  mv -fT -- "$temporary" "$BACKUP_DIR/networkmanager-identity.tsv" ||
    die 'cannot publish complete NetworkManager identity snapshot'
}
modify_networkmanager_profiles() {
  local file="$BACKUP_DIR/networkmanager-profiles.tsv"
  local uuid dns4_b64 ignore4_b64 dns6_b64 ignore6_b64 method4_b64 method6_b64 eap_b64
  local dns4 ignore4 dns6 ignore6 method4 method6 eap type nm_error
  report_section 'NetworkManager profiles'
  [[ -f "$file" ]] || return 0
  while IFS='|' read -r uuid dns4_b64 ignore4_b64 dns6_b64 ignore6_b64 \
    method4_b64 method6_b64 eap_b64; do
    [[ -n "$uuid" ]] || continue
    [[ "$uuid" =~ ^[0-9a-fA-F-]{36}$ ]] || {
      warn "ignoring invalid NetworkManager UUID: $uuid"
      continue
    }
    dns4=$(unb64 "$dns4_b64" 2>/dev/null || true)
    ignore4=$(unb64 "$ignore4_b64" 2>/dev/null || true)
    dns6=$(unb64 "$dns6_b64" 2>/dev/null || true)
    ignore6=$(unb64 "$ignore6_b64" 2>/dev/null || true)
    method4=$(unb64 "$method4_b64" 2>/dev/null || true)
    method6=$(unb64 "$method6_b64" 2>/dev/null || true)
    eap=$(unb64 "$eap_b64" 2>/dev/null || true)
    if [[ -n "$eap" ]] && ! ((SKIP_DNS)); then
      warn "skipping 802.1X profile $uuid: clearing DNS could break authentication"
      report_line 'skipped' "802.1X profile $uuid left unchanged"
      continue
    fi
    if ! ((SKIP_DNS)); then
      if [[ "$method4" == 'manual' || "$method6" == 'manual' ]]; then
        if ((FORCE_PROFILE_DNS == 0)); then
          warn "skipping static profile $uuid: use --force-profile-dns to clear its DNS"
          report_line 'skipped' "static profile $uuid left unchanged"
          continue
        fi
        warn "clearing static DNS on profile $uuid because --force-profile-dns was used"
      fi
      if ! nm_error=$(nmcli connection modify "$uuid" \
        ipv4.ignore-auto-dns yes ipv6.ignore-auto-dns yes 2>&1); then
        warn "could not set ignore-auto-dns on profile $uuid: $nm_error"
        report_line 'warning' "nmcli set ignore-auto-dns on profile $uuid failed: $nm_error"
        continue
      fi
      if [[ "$method4" != 'manual' && "$method6" != 'manual' ]] || ((FORCE_PROFILE_DNS)); then
        if ! nm_error=$(nmcli connection modify "$uuid" ipv4.dns '' ipv6.dns '' 2>&1); then
          warn "could not clear per-profile DNS on $uuid: $nm_error"
          report_line 'warning' "nmcli clear per-profile DNS on $uuid failed: $nm_error"
        fi
      fi
    fi
    type=$(LC_ALL=C nmcli -g connection.type connection show "$uuid" 2>/dev/null || true)
    if [[ -n "$type" ]] && ((FORCE_PROFILE_IDENTITY)) && ! ((SKIP_IDENTITY)); then
      case "$type" in
        802-3-ethernet)
          if ! nm_error=$(nmcli connection modify "$uuid" ethernet.cloned-mac-address stable 2>&1); then
            warn "could not set cloned MAC on profile $uuid: $nm_error"
            report_line 'warning' "nmcli set cloned MAC on profile $uuid failed: $nm_error"
          fi
          ;;
        802-11-wireless)
          if ! nm_error=$(nmcli connection modify "$uuid" wifi.cloned-mac-address stable 2>&1); then
            warn "could not set cloned MAC on profile $uuid: $nm_error"
            report_line 'warning' "nmcli set cloned MAC on profile $uuid failed: $nm_error"
          fi
          ;;
      esac
      # shellcheck disable=SC2016
      if ! nm_error=$(nmcli connection modify "$uuid" \
        connection.stable-id '${CONNECTION}/${BOOT}' \
        ipv4.dhcp-client-id stable \
        ipv4.dhcp-send-hostname no \
        ipv6.dhcp-send-hostname no \
        ipv6.dhcp-duid ll \
        ipv6.addr-gen-mode stable-privacy \
        ipv6.ip6-privacy 2 2>&1); then
        warn "could not force identity on profile $uuid: $nm_error"
        report_line 'warning' "nmcli force identity on profile $uuid failed: $nm_error"
      fi
    fi
  done <"$file"
}

verify_networkmanager() {
  local config
  config=$(hostpath /etc/NetworkManager/conf.d/00-moriarty-identity.conf)
  local listing uuid type dns4 method4 ignore4 dns6 method6 ignore6
  report_section 'NetworkManager'
  if ! ((SKIP_IDENTITY)); then
    if [[ -f "$config" ]]; then
      if grep -Fq "connection.stable-id=\${CONNECTION}/\${BOOT}" "$config" &&
        grep -Fq 'cloned-mac-address=stable' "$config"; then
        report_line 'applied' 'per-boot stable identity defaults are present'
      else
        record_status 'mismatch' "$config does not contain the expected identity policy"
      fi
    else
      record_status 'missing' "$config is missing"
    fi
    if command -v NetworkManager >/dev/null 2>&1; then
      if NetworkManager --print-config 2>/dev/null |
        grep -Fq "connection.stable-id=\${CONNECTION}/\${BOOT}"; then
        report_line 'applied' 'NetworkManager merged configuration contains stable-id'
      else
        record_status 'mismatch' 'NetworkManager merged configuration does not show stable-id'
      fi
    fi
  fi
  if ! ((SKIP_DNS)); then
    listing=$(LC_ALL=C nmcli -t -f UUID,TYPE connection show 2>/dev/null || true)
    while IFS=: read -r uuid type; do
      [[ "$type" == '802-3-ethernet' || "$type" == '802-11-wireless' ]] || continue
      [[ "$uuid" =~ ^[0-9a-fA-F-]{36}$ ]] || continue
      method4=$(nm_value "$uuid" ipv4.method)
      dns4=$(nm_value "$uuid" ipv4.dns)
      ignore4=$(nm_value "$uuid" ipv4.ignore-auto-dns)
      method6=$(nm_value "$uuid" ipv6.method)
      dns6=$(nm_value "$uuid" ipv6.dns)
      ignore6=$(nm_value "$uuid" ipv6.ignore-auto-dns)
      if [[ "$method4" != 'manual' && -n "$dns4" ]]; then
        record_status 'mismatch' "profile $uuid still carries IPv4 DNS '$dns4'"
      elif [[ "$ignore4" != 'yes' ]]; then
        record_status 'mismatch' "profile $uuid does not set ipv4.ignore-auto-dns=yes"
      else
        report_line 'applied' "profile $uuid has IPv4 profile DNS disabled"
      fi
      if [[ "$method6" != 'manual' && -n "$dns6" ]]; then
        record_status 'mismatch' "profile $uuid still carries IPv6 DNS '$dns6'"
      elif [[ "$ignore6" != 'yes' ]]; then
        record_status 'mismatch' "profile $uuid does not set ipv6.ignore-auto-dns=yes"
      else
        report_line 'applied' "profile $uuid has IPv6 profile DNS disabled"
      fi
    done <<<"$listing"
  fi
  if ! ((SKIP_IDENTITY)); then
    report_line 'pending-reboot' 'cloned MAC, DHCP client-id and IPv6 identity rotate after reboot'
  fi
  if ! ((SKIP_DNS)); then
    verify_nm_effective_dns
  fi
}

verify_nm_effective_dns() {
  local effective rc=0
  report_section 'NetworkManager DNS mode'
  effective=$(nm_effective_dns) || rc=$?
  case "$rc" in
    0)
      if [[ "$effective" == 'none' ]]; then
        report_line 'applied' 'NetworkManager effective main.dns is none'
      else
        record_status 'mismatch' "NetworkManager effective main.dns is '$effective', expected 'none'; check conf.d ordering and NetworkManager-intern.conf"
      fi
      ;;
    1)
      record_status 'mismatch' 'NetworkManager merged configuration does not set main.dns=none'
      ;;
    2)
      record_status 'mismatch' 'NetworkManager --print-config failed; cannot verify effective main.dns'
      ;;
    3)
      report_line 'info' 'NetworkManager is not installed; it cannot overwrite /etc/resolv.conf'
      ;;
  esac
}

# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------

# DNSCrypt 2.1.22 added post-quantum Minisign 2 list signatures. Use the new
# key only when the installed binary supports it; older versions keep the
# classic key (still maintained for them, so this is not a break-fix).
dnscrypt_minisign_key() {
  local version major minor patch rest
  version=$(dnscrypt-proxy -version 2>/dev/null | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)
  IFS=. read -r major minor patch rest <<<"${version:-0.0.0}"
  major=${major:-0}
  minor=${minor:-0}
  patch=${patch:-0}
  if ((major > 2 || (major == 2 && minor > 1) || (\
    major == 2 && minor == 1 && patch >= 22))); then
    printf '%s\n' 'U0zhu61xblqoK2a1r2tjANyXlfw0R8D1n7ab3K3QIEjwnLgO2rvlBDCh'
  else
    printf '%s\n' 'RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3'
  fi
}

build_dnscrypt_config() {
  local output=$1 minisign_key
  minisign_key=$(dnscrypt_minisign_key)
  cat >"$output" <<EOF
# Moriarty: local encrypted resolver.
# server_names is an explicit, pinned list. The require_* filters do not apply
# to explicit names, so Moriarty verifies the metadata with dnscrypt-proxy -list
# before switching the host resolver. The require_* flags below only assert the
# operators' declared properties; they are not cryptographic proof of no-logging
# or of correct DNSSEC validation by the upstream.
listen_addresses = ['127.0.0.1:53']
server_names = ['quad9-dnscrypt-ip4-nofilter-pri', 'dns.digitale-gesellschaft.ch']

require_dnssec = true
require_nolog = true
require_nofilter = true
doh_servers = true
dnscrypt_servers = true
ipv4_servers = true
# IPv6-only upstreams are not used; see docs/COMPATIBILITY.md.
ipv6_servers = false

cache = true
cache_size = 4096
# 2400s (40 min) minimum TTL reduces query volume but can delay adopting DNS
# failover/record changes. Lower it if you run frequently changing services.
cache_min_ttl = 2400

# Bootstrap is plain DNS. It is used to fetch the signed resolver list and to
# locate DoH endpoints, and may be needed again when the list refreshes; it is
# not a one-time-only event. User queries go through the encrypted servers.
bootstrap_resolvers = ['9.9.9.9:53', '149.112.112.112:53']
ignore_system_dns = true
netprobe_timeout = 30
block_unqualified = true
block_undelegated = true

[sources.public-resolvers]
urls = ['https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/public-resolvers.md', 'https://download.dnscrypt.info/resolvers-list/v3/public-resolvers.md', 'https://cdn.jsdelivr.net/gh/DNSCrypt/dnscrypt-resolvers@master/v3/public-resolvers.md']
cache_file = '/var/cache/dnscrypt-proxy/public-resolvers.md'
minisign_key = '$minisign_key'
refresh_delay = 72
# Keep a verified signed cache usable for up to seven days if refresh fails.
cache_ttl = 168
EOF
  chmod 0600 "$output"
}

write_dnscrypt_config() {
  local candidate=$1
  [[ -f "$candidate" ]] || die 'DNS configuration preflight file is missing'
  write_file /etc/dnscrypt-proxy/dnscrypt-proxy.toml <"$candidate"
}

# Returns 0 only when both pinned resolvers are present in a filtered list.
# Used by apply (fail closed), --check, and --check-resolvers (for timers).
resolver_metadata_ok() {
  local config=${1:-/etc/dnscrypt-proxy/dnscrypt-proxy.toml}
  local temporary list name failed=0
  if [[ ! -f "$config" ]]; then
    record_status 'missing' "$config is missing"
    return 1
  fi
  if ! command -v timeout >/dev/null 2>&1; then
    record_status 'mismatch' 'timeout is required to verify resolver metadata'
    return 1
  fi
  temporary=$(mktemp /tmp/moriarty-resolvers.XXXXXX)
  register_temp "$temporary"
  sed '/^[[:space:]]*server_names[[:space:]]*=/d' "$config" >"$temporary"
  if ! list=$(timeout --kill-after=5s 30s dnscrypt-proxy -list -config "$temporary" 2>/dev/null); then
    rm -f -- "$temporary"
    record_status 'mismatch' 'could not enumerate resolver metadata; DNSSEC/no-log filters cannot be verified'
    return 1
  fi
  report_section 'resolver metadata'
  for name in quad9-dnscrypt-ip4-nofilter-pri dns.digitale-gesellschaft.ch; do
    if grep -qxF -- "$name" <<<"$list"; then
      report_line 'applied' "$name satisfies DNSSEC/no-log/no-filter filters"
    else
      record_status 'mismatch' "$name does not satisfy the configured resolver filters"
      failed=1
    fi
  done
  rm -f -- "$temporary"
  ((failed == 0))
}

verify_resolver_metadata() {
  local config=$1
  resolver_metadata_ok "$config" ||
    die 'DNS resolver metadata preflight failed; no Moriarty-managed system configuration has been changed. Check connectivity/captive portal access or retry while a valid signed resolver cache is available.'
}

dnscrypt_query_ok() {
  local attempts=${1:-3} delay=${2:-1}
  local attempt answer

  for ((attempt = 1; attempt <= attempts; attempt++)); do
    if answer=$(dig @127.0.0.1 example.com A +time=2 +tries=1 +short 2>/dev/null) &&
      [[ -n "$answer" ]]; then
      return 0
    fi
    if ((attempt < attempts)); then
      sleep "$delay"
    fi
  done

  return 1
}

start_dnscrypt() {
  dnscrypt-proxy -check -config /etc/dnscrypt-proxy/dnscrypt-proxy.toml >/dev/null ||
    die 'dnscrypt-proxy rejected its configuration'
  systemctl disable --now dnscrypt-proxy.socket >/dev/null 2>&1 ||
    warn 'could not disable dnscrypt-proxy.socket (it may not be installed)'
  systemctl enable dnscrypt-proxy.service ||
    die 'could not enable dnscrypt-proxy.service'
  systemctl restart dnscrypt-proxy.service ||
    die 'dnscrypt-proxy failed to start; run journalctl -u dnscrypt-proxy'
  if dnscrypt_query_ok 15 2; then
    ok 'DNSCrypt answers locally'
    return 0
  fi
  die 'DNSCrypt did not answer on 127.0.0.1:53; resolver routing was not changed'
}

write_resolved_config() {
  write_file /etc/systemd/resolved.conf.d/99-moriarty-dns.conf <<'EOF'
# Moriarty: systemd-resolved is a client of the local dnscrypt-proxy.
# DNSSEC=no is intentional: validation is performed by the encrypted upstream
# resolver, not again by resolved. FallbackDNS is empty to avoid plaintext
# leaks if dnscrypt-proxy is unavailable.
[Resolve]
DNS=127.0.0.1
FallbackDNS=
LLMNR=no
MulticastDNS=no
DNSSEC=no
DNSOverTLS=no
CacheFromLocalhost=no
EOF
}

write_resolv_conf() {
  if [[ -L /etc/resolv.conf ]]; then
    warn '/etc/resolv.conf is a symlink; Moriarty replaces the link, not its target'
  fi
  write_file /etc/resolv.conf <<'EOF'
# Generated by Moriarty. Use moriarty-restore.sh to return to the prior resolver.
nameserver 127.0.0.1
options edns0
EOF
}

dns_is_loopback() {
  local value=$1
  value=${value%%#*}
  value=${value%:53}
  value=${value#[}
  value=${value%]}
  value=${value%%\%*}
  [[ "$value" == '127.0.0.1' || "$value" == '::1' ]]
}

verify_dns() {
  local line token resolv
  resolv=$(hostpath /etc/resolv.conf)
  report_section 'DNS'
  if ! grep -Eq '^[[:space:]]*nameserver[[:space:]]+127\.0\.0\.1[[:space:]]*([#;].*)?$' "$resolv" 2>/dev/null; then
    record_status 'mismatch' '/etc/resolv.conf does not point to 127.0.0.1'
  else
    report_line 'applied' '/etc/resolv.conf points to 127.0.0.1'
  fi
  if systemctl is-active --quiet dnscrypt-proxy.service; then
    report_line 'applied' 'dnscrypt-proxy.service is active'
  else
    record_status 'mismatch' 'dnscrypt-proxy.service is not active'
  fi
  if ! command -v dig >/dev/null 2>&1; then
    record_status 'missing' 'dig command is not installed (bind package)'
  else
    if dnscrypt_query_ok; then
      report_line 'applied' 'direct DNSCrypt query succeeded'
    else
      record_status 'mismatch' 'direct DNSCrypt query failed after retries'
    fi
    if dig example.com +time=3 +tries=1 +short 2>/dev/null | grep -q .; then
      report_line 'applied' 'system resolver query succeeded'
    else
      record_status 'mismatch' 'system resolver query failed'
    fi
  fi
  if getent ahosts example.com >/dev/null 2>&1; then
    report_line 'applied' 'NSS/getent resolution succeeded'
  else
    record_status 'mismatch' 'NSS/getent resolution failed'
  fi
  if command -v resolvectl >/dev/null 2>&1; then
    local -a dns_tokens=()
    while IFS= read -r line; do
      case "$line" in
        'Global:'* | 'Global '* | 'Link '* | 'Delegate '*)
          line=${line#*:}
          ;;
      esac
      [[ -n "$line" ]] || continue
      # Moriarty sets IFS to newline/tab globally; resolvectl lists
      # multiple servers on one line separated by spaces, so split with
      # an explicit space/tab IFS instead of relying on word splitting.
      # Lines without a colon are wrapped continuations and are split too.
      IFS=$' \t' read -r -a dns_tokens <<<"$line"
      for token in "${dns_tokens[@]}"; do
        [[ -n "$token" ]] || continue
        if ! dns_is_loopback "$token"; then
          record_status 'mismatch' "systemd-resolved still lists foreign DNS server $token"
        fi
      done
    done < <(resolvectl dns 2>/dev/null || true)
  fi
  if ((SKIP_NETWORK)); then
    verify_nm_effective_dns
  fi
}

# ---------------------------------------------------------------------------
# Avahi and UFW
# ---------------------------------------------------------------------------

set_avahi_publishing_off() {
  local file temporary
  file=$(hostpath /etc/avahi/avahi-daemon.conf)
  [[ -f "$file" ]] || {
    warn 'Avahi is not installed; skipping its configuration'
    return 0
  }
  if ((DRY_RUN)); then
    printf '  [dry-run] would update %s\n' "$file"
    return 0
  fi
  backup_path "$file"
  temporary=$(mktemp /etc/avahi/.avahi-daemon.conf.moriarty.XXXXXX) ||
    die 'cannot create Avahi temporary file'
  register_temp "$temporary"
  awk '
    BEGIN { section=""; in_publish=0; publish_seen=0; key_seen=0 }
    /^\[[^]]+\][[:space:]]*$/ {
      if (in_publish && !key_seen) { print "disable-publishing=yes"; key_seen=1 }
      section=$0
      sub(/^\[/, "", section)
      sub(/\].*$/, "", section)
      section=tolower(section)
      in_publish=(section == "publish")
      if (in_publish) publish_seen=1
      print
      next
    }
    {
      if ($0 ~ /^[[:space:]]*#?[[:space:]]*disable-publishing[[:space:]]*=/) {
        # Drop the key everywhere else; it is only valid in [publish].
        if (in_publish) {
          if (!key_seen) print "disable-publishing=yes"
          key_seen=1
        }
        next
      }
      print
    }
    END {
      if (in_publish && !key_seen) print "disable-publishing=yes"
      if (!publish_seen) print "\n[publish]\ndisable-publishing=yes"
    }
  ' "$file" >"$temporary" || {
    rm -f -- "$temporary"
    die 'cannot update Avahi configuration'
  }
  chmod --reference="$file" "$temporary"
  chown --reference="$file" "$temporary" 2>/dev/null || true
  sync -- "$temporary" 2>/dev/null || true
  mv -fT -- "$temporary" "$file"
}

set_ufw_sysctl() {
  local key=$1 value=$2 temporary output
  local file
  file=$(hostpath /etc/ufw/sysctl.conf)
  [[ -f "$file" ]] || return 0
  if ((DRY_RUN)); then
    printf '  [dry-run] would set %s=%s in %s\n' "$key" "$value" "$file"
    return 0
  fi
  backup_path "$file"
  temporary=$(mktemp /etc/ufw/.sysctl.conf.moriarty.XXXXXX) ||
    die 'cannot create UFW sysctl temporary file'
  register_temp "$temporary"
  output=$(awk -v key="$key" -v value="$value" '
    BEGIN { prefix=key "="; found=0 }
    {
      line=$0
      normalized=line
      sub(/^[[:space:]]*#[[:space:]]*/, "", normalized)
      sub(/^[[:space:]]*/, "", normalized)
      if (index(normalized, prefix) == 1) {
        if (!found) print key "=" value
        found=1
      } else {
        print line
      }
    }
    END { if (!found) print key "=" value }
  ' "$file") || {
    rm -f -- "$temporary"
    die 'cannot update UFW sysctl settings'
  }
  printf '%s\n' "$output" >"$temporary"
  chmod --reference="$file" "$temporary"
  chown --reference="$file" "$temporary" 2>/dev/null || true
  sync -- "$temporary" 2>/dev/null || true
  mv -fT -- "$temporary" "$file"
}

verify_avahi() {
  local config value
  config=$(hostpath /etc/avahi/avahi-daemon.conf)
  report_section 'Avahi'
  if [[ ! -f "$config" ]]; then
    report_line 'info' 'Avahi is not installed; nothing to verify'
    return 0
  fi
  value=$(awk '
    BEGIN { sec = ""; value = "" }
    /^\[[^]]+\][[:space:]]*$/ {
      sec = tolower($0)
      gsub(/^[[:space:]]*\[|\][[:space:]]*$/, "", sec)
      next
    }
    sec == "publish" && $0 ~ /^[[:space:]]*disable-publishing[[:space:]]*=/ {
      line = $0
      sub(/^[^=]*=/, "", line)
      sub(/#.*$/, "", line)
      gsub(/[[:space:]]/, "", line)
      value = tolower(line)
    }
    END { print value }
  ' "$config")
  if [[ "$value" == 'yes' ]]; then
    report_line 'applied' 'Avahi publishing is disabled in [publish]'
  else
    record_status 'mismatch' "Avahi [publish] disable-publishing is '${value:-unset}', expected 'yes'"
  fi
  if command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet avahi-daemon; then
      report_line 'applied' 'avahi-daemon.service is active'
    elif systemctl is-enabled --quiet avahi-daemon; then
      record_status 'mismatch' 'avahi-daemon.service is enabled but not active'
    else
      report_line 'info' 'avahi-daemon.service is not active or enabled'
    fi
  fi
}

verify_ufw() {
  local file pair key expected value
  file=$(hostpath /etc/ufw/sysctl.conf)
  report_section 'UFW sysctl'
  if [[ ! -f "$file" ]]; then
    report_line 'info' 'UFW sysctl file is not present; UFW is not installed or not configured'
    return 0
  fi
  for pair in \
    net/ipv4/conf/all/rp_filter=2 \
    net/ipv4/conf/default/rp_filter=2 \
    net/ipv4/conf/all/log_martians=1 \
    net/ipv4/conf/default/log_martians=1; do
    key=${pair%%=*}
    expected=${pair##*=}
    value=$(awk -v key="$key" '
      /^[[:space:]]*#/ { next }
      {
        line = $0
        sub(/^[[:space:]]*/, "", line)
        if (index(line, key "=") == 1 || index(line, key " = ") == 1) {
          split(line, parts, "=")
          value = parts[2]
          sub(/#.*$/, "", value)
          gsub(/[[:space:]]/, "", value)
          last = value
        }
      }
      END { print last }
    ' "$file")
    if [[ "$value" == "$expected" ]]; then
      report_line 'applied' "UFW $key=$expected"
    else
      record_status 'mismatch' "UFW $key is '${value:-unset}', expected '$expected'"
    fi
  done
  report_line 'info' 'UFW sysctl file checked only; firewall state and rules are not verified'
}

# ---------------------------------------------------------------------------
# Backup metadata and rollback
# ---------------------------------------------------------------------------

create_backup_dir() {
  BACKUP_DIR=$(mktemp -d "/root/moriarty-backup.$(date +%Y%m%d_%H%M%S).XXXXXX") ||
    die 'cannot create backup directory'
  chmod 0700 "$BACKUP_DIR"
  MANIFEST="$BACKUP_DIR/MANIFEST"
  printf '# moriarty-manifest-v2\n' >"$MANIFEST"
  chmod 0600 "$MANIFEST"
  REPORT_FILE="$BACKUP_DIR/report.txt"
  : >"$REPORT_FILE"
  chmod 0600 "$REPORT_FILE"
  cat >"$BACKUP_DIR/META" <<EOF
version	$VERSION
profile	$PROFILE
created	$(date -u +%Y-%m-%dT%H:%M:%SZ)
hostname	$(hostname 2>/dev/null || printf 'unknown')
kernel	$(uname -r)
EOF
  chmod 0600 "$BACKUP_DIR/META"
}

capture_service_state() {
  local unit enabled active fragment_path fragment_b64
  local -a units=(
    dnscrypt-proxy.service dnscrypt-proxy.socket
    NetworkManager.service systemd-resolved.service avahi-daemon.service
    chronyd.service systemd-timesyncd.service ufw.service
  )
  : >"$BACKUP_DIR/systemd-units.tsv"
  chmod 0600 "$BACKUP_DIR/systemd-units.tsv"
  for unit in "${units[@]}"; do
    enabled=$(systemctl is-enabled "$unit" 2>/dev/null || true)
    active=$(systemctl is-active "$unit" 2>/dev/null || true)
    [[ -n "$enabled" ]] || enabled=not-found
    [[ -n "$active" ]] || active=inactive
    fragment_b64=
    case "$enabled" in
      linked | linked-runtime)
        fragment_path=$(systemctl show --property=FragmentPath --value "$unit" 2>/dev/null || true)
        [[ "$fragment_path" == /* && -f "$fragment_path" ]] ||
          die "cannot snapshot the source path for linked systemd unit $unit"
        fragment_b64=$(printf '%s' "$fragment_path" | base64 -w0)
        ;;
    esac
    printf '%s\t%s\t%s\t%s\n' "$unit" "$enabled" "$active" "$fragment_b64" \
      >>"$BACKUP_DIR/systemd-units.tsv"
  done
}

rollback_changes() {
  local rollback_ok=1
  ((CHANGES_STARTED)) || return 0
  CHANGES_STARTED=0
  warn 'A phase failed; rolling back configuration changes from this run.'
  restore_ufw_firewall_state || rollback_ok=0
  if [[ -f "$MANIFEST" ]]; then
    while IFS=$'\t' read -r action path _; do
      case "$action" in
        modified | created) ;;
        *) continue ;;
      esac
      if ! restore_one_path "$path"; then
        warn "could not roll back $path"
        rollback_ok=0
      fi
    done < <(tac -- "$MANIFEST")
  fi
  restore_networkmanager_profiles || rollback_ok=0
  restore_networkmanager_identity || rollback_ok=0
  if ! systemctl daemon-reload >/dev/null 2>&1; then
    warn 'systemd daemon-reload failed during rollback'
    rollback_ok=0
  fi
  if command -v sysctl >/dev/null 2>&1; then
    sysctl --system >/dev/null 2>&1 || warn 'sysctl --system reported an error during rollback'
  fi
  restore_sysctl_runtime || rollback_ok=0
  systemctl try-restart NetworkManager.service >/dev/null 2>&1 ||
    {
      warn 'NetworkManager restart failed during rollback'
      rollback_ok=0
    }
  systemctl try-restart systemd-resolved.service >/dev/null 2>&1 ||
    {
      warn 'systemd-resolved restart failed during rollback'
      rollback_ok=0
    }
  restore_systemd_states || rollback_ok=0

  if ((rollback_ok)); then
    ok 'Rollback completed; installed packages remain installed.'
    return 0
  fi
  return 1
}

on_exit() {
  local status=$?
  trap - EXIT
  if ((status != 0)); then
    if ((ROLLBACK_ON_ERROR == 1 && CHANGES_STARTED == 1)); then
      rollback_changes || warn 'Rollback did not complete cleanly.'
    fi
    if [[ -n "$BACKUP_DIR" && -d "$BACKUP_DIR" ]]; then
      printf '\nBackup retained at: %s\n' "$BACKUP_DIR" >&2
      printf 'Full restore: sudo ./moriarty-restore.sh %q\n' "$BACKUP_DIR" >&2
      printf 'Report: %s\n' "$REPORT_FILE" >&2
    fi
  fi
  cleanup_temps
  exit "$status"
}
trap on_exit EXIT

# ---------------------------------------------------------------------------
# Main phases
# ---------------------------------------------------------------------------

print_summary() {
  printf '\n%sSummary%s\n' "$BOLD" "$RESET"
  printf '  sysctl applied:     %s\n' "$SYSCTL_APPLIED"
  printf '  sysctl unsupported: %s\n' "$SYSCTL_UNSUPPORTED"
  printf '  sysctl rejected:    %s\n' "$SYSCTL_REJECTED"
  printf '  sysctl mismatch:    %s\n' "$SYSCTL_MISMATCH"
  printf '  sysctl next boot:   %s\n' "$SYSCTL_PENDING_REBOOT"
  printf '  warnings:           %s\n' "$WARNINGS"
  if ((CHECK_ONLY)); then
    printf '  check errors:       %s\n' "$CHECK_ERRORS"
    printf '  check warnings:     %s\n' "$CHECK_WARNINGS"
  fi
}

dry_run_plan() {
  local dns='' modules='' network='' identity='' avahi='' ufw='' chrony='' firewall=''
  ((SKIP_DNS)) && dns=' (skipped by --skip-dns)'
  ((SKIP_MODULES)) && modules=' (skipped by --skip-modules)'
  ((SKIP_NETWORK)) && network=' (skipped by --skip-network; DNS needs effective dns=none)'
  ((SKIP_IDENTITY)) && identity=' (identity skipped by --skip-identity)'
  ((SKIP_AVAHI)) && avahi=' (skipped by --skip-avahi)'
  ((SKIP_UFW)) && ufw=' (skipped by --skip-ufw)'
  ((ENABLE_CHRONY_NTS)) && chrony=' (requested)'
  ((ENABLE_FIREWALL)) && firewall=' (requested; existing managers/rulesets will be preflighted)'

  section "Moriarty $VERSION dry-run (profile: $PROFILE, performance: $PERFORMANCE)"
  log 'The following components would be processed:'
  log "  [1/9] dependencies: requested packages (DNS: dnscrypt-proxy + bind${dns}; Chrony: chrony${chrony}; firewall: ufw + iptables + nftables${firewall})"
  log "  [2/9] sysctl: apply and verify hardening; performance profile: $PERFORMANCE"
  log "  [3/9] modules: modprobe install /bin/false policy${modules}"
  log "  [4/9] NetworkManager: stable per-boot identity and profile DNS policy${network}${identity}"
  log "  [5/9] DNS: dnscrypt-proxy on 127.0.0.1:53, metadata check, resolver switch${dns}"
  log "  [6/9] resolved/Avahi/UFW sysctl: drop-in, publishing and optional sysctl alignment${dns}${avahi}${ufw}"
  log "  [7/9] Chrony: NTS-only authenticated sources${chrony}"
  log "  [8/9] Firewall: UFW default deny incoming, allow outgoing, deny routed${firewall}"
  log "  [9/9] verification: sysctl, DNS, NTS and firewall state${dns}"
  log ''
  log 'Files that would be written (each backed up first):'
  log '  /etc/sysctl.d/99-moriarty-hardening.conf'
  if [[ "$PERFORMANCE" == 'none' ]]; then
    log '  (performance files removed if present: 99-moriarty-performance.conf, 99-moriarty-bbr.conf)'
  else
    log '  /etc/sysctl.d/99-moriarty-performance.conf'
    log '  /etc/modules-load.d/99-moriarty-bbr.conf (if BBR needs loading)'
  fi
  ((SKIP_MODULES)) || log '  /etc/modprobe.d/99-moriarty-blacklist.conf'
  if ! ((SKIP_NETWORK)) && ! ((SKIP_IDENTITY)); then
    log '  /etc/NetworkManager/conf.d/00-moriarty-identity.conf'
  fi
  if ! ((SKIP_DNS)); then
    if ! ((SKIP_NETWORK)); then
      log '  /etc/NetworkManager/conf.d/90-dns-none.conf'
    fi
    log '  /etc/dnscrypt-proxy/dnscrypt-proxy.toml'
    log '  /etc/systemd/resolved.conf.d/99-moriarty-dns.conf'
    log '  /etc/resolv.conf (nameserver 127.0.0.1)'
  fi
  ((SKIP_AVAHI)) || log '  /etc/avahi/avahi-daemon.conf ([publish] disable-publishing=yes, if installed)'
  ((SKIP_UFW)) || log '  /etc/ufw/sysctl.conf (rp_filter/log_martians alignment, if present)'
  ((ENABLE_CHRONY_NTS)) && log '  /etc/chrony.conf (managed NTS-only marker block)'
  if ((ENABLE_FIREWALL)); then
    log '  /etc/default/ufw (IPV6=yes)'
    log '  /etc/ufw/ufw.conf, user.rules and user6.rules (backed up before changes)'
  fi
  log ''
  log 'Needs network connectivity:'
  if ((SKIP_DNS)) && ! ((ENABLE_CHRONY_NTS || ENABLE_FIREWALL)); then
    log '  none (DNS phase skipped); no optional packages requested'
  else
    log '  pacman package download for the selected components'
    ((SKIP_DNS)) || log '  signed resolver-list fetch and metadata check'
    ((ENABLE_CHRONY_NTS)) && log '  NTS-KE/TLS connectivity to the selected time sources'
  fi
  log ''
  log 'Pending reboot (not fully effective until restart):'
  ((SKIP_MODULES)) || log '  module blacklist for already-loaded/built-in modules'
  if ! ((SKIP_NETWORK)) && ! ((SKIP_IDENTITY)); then
    log '  cloned MAC, DHCP client-id/DUID and IPv6 identity rotation'
  fi
  [[ "$PERFORMANCE" != 'none' ]] && log '  tcp_bbr module load (persisted via modules-load.d)'
  [[ "$PROFILE" == 'strict' ]] &&
    log '  kernel.kexec_load_disabled=1 cannot be reverted until reboot'
  log '  kernel.unprivileged_bpf_disabled=1 from older runs stays until reboot (persisted value is 2)'
  log ''
  log 'No changes were made.'
}

run_check() {
  local candidate performance path full cfg saved_report check_lock_timeout=30
  local -a paths=()
  if [[ -n ${MORIARTY_ROOT:-} ]]; then
    [[ -d "$MORIARTY_ROOT" ]] || die "MORIARTY_ROOT is not a directory: $MORIARTY_ROOT"
    ROOT_PREFIX=$(realpath -e -- "$MORIARTY_ROOT") || die 'cannot resolve MORIARTY_ROOT'
    [[ "$ROOT_PREFIX" == '/' ]] && ROOT_PREFIX=''
  fi
  case "${MORIARTY_CHECK_LOCK_TIMEOUT:-30}" in
    '' | *[!0-9]*) ;;
    *) check_lock_timeout=$MORIARTY_CHECK_LOCK_TIMEOUT ;;
  esac
  acquire_check_lock "$check_lock_timeout"
  candidate=$(mktemp /tmp/moriarty-check-sysctl.XXXXXX)
  performance=$(mktemp /tmp/moriarty-check-performance.XXXXXX)
  REPORT_FILE=$(mktemp /tmp/moriarty-check-report.XXXXXX)
  register_temp "$candidate"
  register_temp "$performance"
  register_temp "$REPORT_FILE"
  build_sysctl_candidate "$candidate"
  build_performance_candidate "$performance"
  report_section 'Moriarty check'
  report_line 'info' "version=$VERSION profile=$PROFILE performance=$PERFORMANCE"
  if [[ -n "$ROOT_PREFIX" ]]; then
    report_line 'info' "audit root=$ROOT_PREFIX"
  fi

  report_section 'skipped components'
  ((SKIP_MODULES)) && report_line 'info' 'modules skipped by --skip-modules'
  ((SKIP_NETWORK)) && report_line 'info' 'NetworkManager skipped by --skip-network'
  ((SKIP_IDENTITY)) && report_line 'info' 'NetworkManager identity skipped by --skip-identity'
  ((SKIP_DNS)) && report_line 'info' 'DNS skipped by --skip-dns'
  ((SKIP_AVAHI)) && report_line 'info' 'Avahi skipped by --skip-avahi'
  ((SKIP_UFW)) && report_line 'info' 'UFW skipped by --skip-ufw'
  [[ "$PERFORMANCE" == 'none' ]] &&
    report_line 'info' 'performance profile disabled (--performance none)'

  check_sysctl_candidate "$candidate" 'hardening'
  if [[ "$PERFORMANCE" != 'none' ]]; then
    if [[ -s "$performance" ]]; then
      check_sysctl_candidate "$performance" "performance ($PERFORMANCE)"
    else
      if [[ -n "$PERFORMANCE_NOTE" ]]; then
        record_status 'warning' "$PERFORMANCE_NOTE"
      else
        record_status 'warning' "performance profile $PERFORMANCE requested but no settings are applicable on this kernel"
      fi
    fi
  fi

  report_section 'files'
  paths=(/etc/sysctl.d/99-moriarty-hardening.conf)
  if [[ "$PERFORMANCE" != 'none' ]] && [[ -s "$performance" ]]; then
    paths+=(/etc/sysctl.d/99-moriarty-performance.conf)
  fi
  if ! ((SKIP_MODULES)); then
    paths+=(/etc/modprobe.d/99-moriarty-blacklist.conf)
  fi
  if ! ((SKIP_NETWORK)) && ! ((SKIP_IDENTITY)); then
    paths+=(/etc/NetworkManager/conf.d/00-moriarty-identity.conf)
  fi
  if ! ((SKIP_DNS)); then
    if ! ((SKIP_NETWORK)); then
      paths+=(/etc/NetworkManager/conf.d/90-dns-none.conf)
    fi
    paths+=(
      /etc/dnscrypt-proxy/dnscrypt-proxy.toml
      /etc/systemd/resolved.conf.d/99-moriarty-dns.conf
    )
  fi
  for path in "${paths[@]}"; do
    full=$(hostpath "$path")
    if [[ -f "$full" ]]; then
      report_line 'applied' "$path exists"
    else
      record_status 'missing' "$path is missing"
    fi
  done

  if ! ((SKIP_NETWORK)); then
    if ! ((SKIP_DNS && SKIP_IDENTITY)); then
      verify_networkmanager
    fi
  fi
  if ! ((SKIP_MODULES)); then
    verify_module_policy "$(hostpath /etc/modprobe.d/99-moriarty-blacklist.conf)"
  fi
  if ! ((SKIP_DNS)); then
    verify_dns
    cfg=$(hostpath /etc/dnscrypt-proxy/dnscrypt-proxy.toml)
    if [[ -f "$cfg" ]]; then
      resolver_metadata_ok "$cfg" ||
        record_status 'mismatch' 'pinned resolvers no longer satisfy the DNSSEC/no-log/no-filter filters (revalidation)'
    fi
  fi
  if ! ((SKIP_AVAHI)); then
    verify_avahi
  fi
  if ! ((SKIP_UFW)); then
    verify_ufw
  fi
  if ((ENABLE_CHRONY_NTS)); then
    verify_chrony_nts
  fi
  if ((ENABLE_FIREWALL)); then
    detect_existing_ufw
    verify_firewall_profile
  fi

  print_summary
  report_line 'info' "check_errors=$CHECK_ERRORS check_warnings=$CHECK_WARNINGS"
  saved_report=$(mktemp /tmp/moriarty-check-report.XXXXXX) ||
    die 'cannot create a secure copy of the check report'
  if cp -- "$REPORT_FILE" "$saved_report"; then
    prune_check_reports /tmp
    log "Full report saved to $saved_report"
  else
    rm -f -- "$saved_report"
    warn 'could not save a persistent copy of the check report'
  fi
  rm -f -- "$candidate" "$performance"
  if ((CHECK_ERRORS > 0 || SYSCTL_FAILURES > 0)); then
    warn "check found $CHECK_ERRORS error(s) and $SYSCTL_FAILURES mandatory sysctl failure(s)"
    return 1
  fi
  ok 'check completed without errors'
  return 0
}

main() {
  local candidate performance dnscrypt_candidate packages_count
  local CHRONY_CANDIDATE=''
  local -a packages=()
  while (($#)); do
    case "$1" in
      -h | --help)
        usage
        exit 0
        ;;
      -V | --version)
        printf '%s %s\n' "$PROG" "$VERSION"
        exit 0
        ;;
      -n | --dry-run) DRY_RUN=1 ;;
      --check) CHECK_ONLY=1 ;;
      --check-resolvers) CHECK_RESOLVERS=1 ;;
      --audit-network) AUDIT_NETWORK=1 ;;
      --audit-security) AUDIT_SECURITY=1 ;;
      --audit-time) AUDIT_TIME=1 ;;
      --audit-fingerprint) AUDIT_FINGERPRINT=1 ;;
      --enable-chrony-nts) ENABLE_CHRONY_NTS=1 ;;
      --enable-firewall) ENABLE_FIREWALL=1 ;;
      -y | --yes) ASSUME_YES=1 ;;
      --profile)
        (($# >= 2)) || die '--profile requires an argument'
        PROFILE=$2
        shift
        ;;
      --profile=*) PROFILE=${1#*=} ;;
      --performance)
        (($# >= 2)) || die '--performance requires an argument'
        PERFORMANCE=$2
        shift
        ;;
      --performance=*) PERFORMANCE=${1#*=} ;;
      --skip-modules) SKIP_MODULES=1 ;;
      --skip-network) SKIP_NETWORK=1 ;;
      --skip-identity) SKIP_IDENTITY=1 ;;
      --skip-dns) SKIP_DNS=1 ;;
      --skip-avahi) SKIP_AVAHI=1 ;;
      --skip-ufw) SKIP_UFW=1 ;;
      --force-profile-dns) FORCE_PROFILE_DNS=1 ;;
      --force-profile-identity) FORCE_PROFILE_IDENTITY=1 ;;
      --no-rollback) ROLLBACK_ON_ERROR=0 ;;
      --no-color) USE_COLOR=0 ;;
      --)
        shift
        break
        ;;
      -*) die "unknown option: $1 (try --help)" ;;
      *) die "unexpected argument: $1 (try --help)" ;;
    esac
    shift
  done

  case "$PROFILE" in
    balanced | strict) ;;
    *) die "invalid profile: $PROFILE (expected balanced or strict)" ;;
  esac
  case "$PERFORMANCE" in
    none | balanced | bbr) ;;
    *) die "invalid performance profile: $PERFORMANCE (expected none, balanced or bbr)" ;;
  esac
  if ((SKIP_NETWORK && FORCE_PROFILE_DNS)); then
    die '--skip-network and --force-profile-dns cannot be combined'
  fi
  if ((SKIP_NETWORK && FORCE_PROFILE_IDENTITY)); then
    die '--skip-network and --force-profile-identity cannot be combined'
  fi
  if ((SKIP_IDENTITY && FORCE_PROFILE_IDENTITY)); then
    die '--skip-identity and --force-profile-identity cannot be combined'
  fi
  if ((SKIP_DNS && FORCE_PROFILE_DNS)); then
    die '--skip-dns and --force-profile-dns cannot be combined'
  fi
  if ((USE_COLOR == 0)); then
    RED=''
    GREEN=''
    YELLOW=''
    BOLD=''
    RESET=''
  fi

  audit_count=$((AUDIT_NETWORK + AUDIT_SECURITY + AUDIT_TIME + AUDIT_FINGERPRINT))
  if ((audit_count > 1)); then
    die 'choose only one audit mode per invocation'
  fi
  if ((audit_count > 0 && (ENABLE_CHRONY_NTS || ENABLE_FIREWALL))); then
    die 'audit modes cannot be combined with --enable-chrony-nts or --enable-firewall'
  fi
  if (((audit_count > 0) && (CHECK_ONLY || DRY_RUN || CHECK_RESOLVERS))); then
    die 'audit modes cannot be combined with --check, --dry-run or --check-resolvers'
  fi
  if ((audit_count > 0)); then
    if [[ -n ${MORIARTY_ROOT:-} ]]; then
      [[ -d "$MORIARTY_ROOT" ]] || die "MORIARTY_ROOT is not a directory: $MORIARTY_ROOT"
      ROOT_PREFIX=$(realpath -e -- "$MORIARTY_ROOT") || die 'cannot resolve MORIARTY_ROOT'
      [[ "$ROOT_PREFIX" == '/' ]] && ROOT_PREFIX=''
    fi
    case "$audit_count" in
      1)
        if ((AUDIT_NETWORK)); then
          audit_network_exposure
        elif ((AUDIT_SECURITY)); then
          audit_security_posture
        elif ((AUDIT_TIME)); then
          audit_time_security
        else
          audit_fingerprint_surface
        fi
        ;;
    esac
    exit 0
  fi

  if ((CHECK_ONLY && DRY_RUN)); then
    die 'choose either --check or --dry-run, not both'
  fi
  if ((CHECK_RESOLVERS && (CHECK_ONLY || DRY_RUN))); then
    die 'choose either --check-resolvers or --check/--dry-run, not both'
  fi
  if ((CHECK_RESOLVERS)); then
    if resolver_metadata_ok; then
      ok 'pinned resolvers still satisfy the DNSSEC/no-log/no-filter filters'
      exit 0
    fi
    warn 'pinned resolver metadata check failed; see journal/report output above'
    exit 1
  fi
  if ((CHECK_ONLY)); then
    run_check
    exit $?
  fi
  if ((DRY_RUN)); then
    dry_run_plan
    exit 0
  fi

  ((EUID == 0)) || die "run as root: sudo bash $PROG"
  [[ -r /etc/os-release ]] || die '/etc/os-release is missing'
  # shellcheck disable=SC1091
  . /etc/os-release
  [[ "${ID:-}" == arch ]] || [[ " ${ID_LIKE:-} " == *"arch"* ]] ||
    warn 'This is not a detected Arch Linux system; continuing at your own risk.'

  for cmd in pacman systemctl sysctl sha256sum base64 flock realpath stat mktemp install sync awk sed grep tac; do
    require_command "$cmd"
  done
  if ! ((SKIP_NETWORK)); then
    require_command nmcli
  fi
  if ((ENABLE_CHRONY_NTS)); then
    preflight_chrony_nts
  fi
  if ((ENABLE_FIREWALL)); then
    detect_firewall_state
  fi
  if ! ((SKIP_MODULES)); then
    require_command modprobe
  fi
  if ! ((SKIP_DNS)); then
    require_command timeout
    require_supported_dns_manager
  fi
  # --skip-network leaves NetworkManager untouched. With encrypted DNS enabled,
  # resolv.conf must not be under NetworkManager's control; verify that before
  # changing anything.
  if ((SKIP_NETWORK && !SKIP_DNS)); then
    require_effective_dns_none
  fi

  if ((ASSUME_YES == 0)); then
    [[ -t 0 ]] || die 'non-interactive shell: use --yes'
    printf '%sThis modifies /etc, kernel settings, NetworkManager and DNS.%s\n' \
      "$YELLOW" "$RESET"
    read -r -p 'Continue? [y/N] ' answer || answer=''
    # Global IFS excludes space, so trim whitespace the user may have typed.
    answer=${answer//[[:space:]]/}
    [[ "$answer" =~ ^([yY]|[yY][eE][sS])$ ]] || {
      log 'Aborted.'
      exit 1
    }
  fi

  install -d -m 0755 /run/lock
  exec 9>"$LOCK_FILE"
  flock -n 9 || die 'another Moriarty process (apply or restore) is already running'

  create_backup_dir
  section "Moriarty $VERSION (profile: $PROFILE)"
  log "Backup and report: $BACKUP_DIR"

  candidate="$BACKUP_DIR/sysctl-candidate.conf"
  performance="$BACKUP_DIR/performance-candidate.conf"
  dnscrypt_candidate="$BACKUP_DIR/dnscrypt-proxy-preflight.toml"
  build_sysctl_candidate "$candidate"
  if ! ((SKIP_NETWORK)); then
    if ! ((SKIP_DNS)) || { ((FORCE_PROFILE_IDENTITY)) && ! ((SKIP_IDENTITY)); }; then
      capture_networkmanager_profiles
    fi
    if ! ((SKIP_IDENTITY)) && ((FORCE_PROFILE_IDENTITY)); then
      capture_networkmanager_identity
    fi
    validate_networkmanager_snapshots ||
      die 'captured NetworkManager snapshots failed validation; refusing to continue'
  fi

  log '[1/9] Dependencies'
  ((SKIP_DNS)) || packages+=(dnscrypt-proxy bind)
  ((ENABLE_CHRONY_NTS)) && packages+=(chrony)
  if ((ENABLE_FIREWALL && !FIREWALL_ALREADY_ACTIVE)); then
    packages+=(ufw iptables nftables)
  fi
  packages_count=${#packages[@]}
  if ((packages_count > 0)); then
    require_command timeout
    timeout --kill-after=10s 300s pacman -S --needed --noconfirm "${packages[@]}" ||
      die 'dependency installation failed or exceeded the 300-second limit; check network and pacman mirrors'
  else
    ok 'no packages requested by the selected components'
  fi
  if ! ((SKIP_DNS)); then
    require_command dnscrypt-proxy
    require_command dig
    ok 'dnscrypt-proxy and bind are installed'
  fi
  if ((ENABLE_CHRONY_NTS)); then
    require_command chronyd
    require_command chronyc
  fi
  if ((ENABLE_FIREWALL && !FIREWALL_ALREADY_ACTIVE)); then
    require_command ufw
    preflight_firewall_rules
    preflight_firewall_ssh
  fi

  # Capture after package installation so newly installed units are recorded as
  # disabled/inactive rather than not-found and can be restored on rollback.
  capture_service_state
  if ((ENABLE_FIREWALL)); then
    capture_ufw_firewall_state
  fi

  # Verify signed resolver metadata before any Moriarty-managed host changes.
  if ! ((SKIP_DNS)); then
    build_dnscrypt_config "$dnscrypt_candidate"
    verify_resolver_metadata "$dnscrypt_candidate"
  fi
  if ((ENABLE_CHRONY_NTS)); then
    CHRONY_CANDIDATE=$(mktemp "$BACKUP_DIR/chrony-preflight.XXXXXX") ||
      die 'cannot create Chrony preflight candidate'
    register_temp "$CHRONY_CANDIDATE"
    build_chrony_candidate "$CHRONY_CANDIDATE"
  fi

  # ensure_bbr_module can write /etc/modules-load.d, so begin the transaction
  # before loading it or applying any other host configuration.
  CHANGES_STARTED=1
  if [[ "$PERFORMANCE" != 'none' ]]; then
    ensure_bbr_module || true
  fi
  build_performance_candidate "$performance"
  capture_sysctl_state "$candidate" "$performance"

  report_section 'environment'
  report_line 'info' "version=$VERSION profile=$PROFILE kernel=$(uname -r)"
  report_line 'info' "backup=$BACKUP_DIR"

  log '[2/9] Applying sysctl hardening profile'
  apply_sysctl_profile "$candidate" /etc/sysctl.d/99-moriarty-hardening.conf 'hardening'
  if [[ "$PERFORMANCE" == 'none' ]]; then
    remove_managed_path /etc/sysctl.d/99-moriarty-performance.conf
    remove_managed_path /etc/modules-load.d/99-moriarty-bbr.conf
    ok 'performance profile disabled; qdisc, congestion control and TCP tuning left unchanged'
    load_and_verify_sysctl /etc/sysctl.d/99-moriarty-hardening.conf
  elif [[ -s "$performance" ]]; then
    apply_performance_profile "$performance" /etc/sysctl.d/99-moriarty-performance.conf
    load_and_verify_sysctl \
      /etc/sysctl.d/99-moriarty-hardening.conf \
      /etc/sysctl.d/99-moriarty-performance.conf
  else
    warn 'no performance settings were applicable; leaving congestion control unchanged'
    remove_managed_path /etc/sysctl.d/99-moriarty-performance.conf
    load_and_verify_sysctl /etc/sysctl.d/99-moriarty-hardening.conf
  fi

  log '[3/9] Configuring module blacklist'
  if ((SKIP_MODULES)); then
    ok 'module policy skipped'
  else
    remove_managed_path /etc/modprobe.d/blacklist-obscure.conf
    write_module_policy /etc/modprobe.d/99-moriarty-blacklist.conf
    verify_module_policy /etc/modprobe.d/99-moriarty-blacklist.conf
    ok 'module policy written (full effect may require reboot)'
  fi

  log '[4/9] Configuring NetworkManager identity policy'
  if ((SKIP_NETWORK)); then
    ok 'NetworkManager phase skipped; dns=none was verified if DNS is enabled'
  else
    if ! ((SKIP_IDENTITY)); then
      remove_managed_path /etc/NetworkManager/conf.d/00-mac-ip-randomize.conf
      write_file /etc/NetworkManager/conf.d/00-moriarty-identity.conf <<'EOF'
[device]
wifi.scan-rand-mac-address=yes

[connection]
# Stable during one boot; changes when NetworkManager creates a new boot ID.
connection.stable-id=${CONNECTION}/${BOOT}
ethernet.cloned-mac-address=stable
wifi.cloned-mac-address=stable
ipv4.dhcp-client-id=stable
ipv4.dhcp-send-hostname=false
ipv6.dhcp-send-hostname=false
ipv6.dhcp-duid=ll
ipv6.addr-gen-mode=stable-privacy
ipv6.ip6-privacy=2
EOF
    else
      ok 'NetworkManager identity policy skipped'
    fi
    if ! ((SKIP_DNS)); then
      write_file /etc/NetworkManager/conf.d/90-dns-none.conf <<'EOF'
[main]
dns=none
EOF
    elif [[ -f /etc/NetworkManager/conf.d/90-dns-none.conf ]]; then
      warn 'DNS phase skipped; 90-dns-none.conf from a previous run is still in place'
    fi
    if ! ((SKIP_DNS)) || { ((FORCE_PROFILE_IDENTITY)) && ! ((SKIP_IDENTITY)); }; then
      modify_networkmanager_profiles
    fi
    if ! ((SKIP_DNS && SKIP_IDENTITY)); then
      nmcli general reload || die 'NetworkManager could not reload its configuration'
      verify_networkmanager
      ok 'NetworkManager defaults and profiles updated'
    else
      ok 'NetworkManager identity and DNS changes skipped'
    fi
  fi

  log '[5/9] Configuring encrypted DNS'
  if ((SKIP_DNS)); then
    ok 'DNS phase skipped'
  else
    write_dnscrypt_config "$dnscrypt_candidate"
    require_effective_dns_none
    start_dnscrypt
    write_resolved_config
    systemctl try-restart systemd-resolved >/dev/null 2>&1 ||
      warn 'systemd-resolved is not active; its configuration will apply when started'
    write_resolv_conf
    if ! ((SKIP_NETWORK)); then
      nmcli general reload || die 'NetworkManager failed to reload after DNS routing changed'
    fi
    ok 'DNS routing switched to dnscrypt-proxy'
  fi

  log '[6/9] Configuring Avahi and UFW sysctl'
  if ((SKIP_AVAHI)); then
    ok 'Avahi phase skipped'
  else
    set_avahi_publishing_off
    if [[ -f /etc/avahi/avahi-daemon.conf ]] &&
      { systemctl is-active --quiet avahi-daemon ||
        systemctl is-enabled --quiet avahi-daemon; }; then
      # Clear a start-limit-hit left behind by an older, invalid configuration.
      systemctl reset-failed avahi-daemon.service avahi-daemon.socket >/dev/null 2>&1 || true
      systemctl restart avahi-daemon >/dev/null 2>&1 ||
        warn 'Avahi config saved, but avahi-daemon could not be restarted'
    fi
  fi
  if ((SKIP_UFW)); then
    ok 'UFW phase skipped'
  else
    if [[ -f /etc/ufw/sysctl.conf ]]; then
      set_ufw_sysctl net/ipv4/conf/all/rp_filter 2
      set_ufw_sysctl net/ipv4/conf/default/rp_filter 2
      set_ufw_sysctl net/ipv4/conf/all/log_martians 1
      set_ufw_sysctl net/ipv4/conf/default/log_martians 1
      ok 'UFW sysctl values aligned'
    else
      warn 'UFW sysctl file not found; no UFW firewall rules were installed or enabled'
    fi
  fi

  log '[7/9] Configuring authenticated NTS time'
  if ((ENABLE_CHRONY_NTS)); then
    configure_chrony_nts "$CHRONY_CANDIDATE"
  else
    ok 'Chrony NTS phase skipped (use --enable-chrony-nts to opt in)'
  fi

  log '[8/9] Configuring optional UFW firewall'
  if ((ENABLE_FIREWALL)); then
    enable_firewall_profile
  else
    ok 'firewall phase skipped (use --enable-firewall to opt in)'
  fi

  log '[9/9] Verifying effective configuration'
  if ! ((SKIP_DNS)); then
    verify_dns
  fi
  if ((ENABLE_CHRONY_NTS)); then
    verify_chrony_nts
  fi
  if ((ENABLE_FIREWALL)); then
    verify_firewall_profile
  fi
  print_summary
  if ((SYSCTL_FAILURES > 0)); then
    die "mandatory sysctl settings failed; review $REPORT_FILE"
  fi

  CHANGES_STARTED=0
  report_section 'result'
  report_line 'success' 'Moriarty completed'
  printf '\n%sCOMPLETE%s\n' "$GREEN" "$RESET"
  printf 'Profile: %s\n' "$PROFILE"
  printf 'Backup: %s\n' "$BACKUP_DIR"
  printf 'Report: %s\n' "$REPORT_FILE"
  printf 'Restore: sudo ./moriarty-restore.sh %q\n' "$BACKUP_DIR"
  printf 'Reboot required so the new MAC, DHCP client-id and module policy take effect.\n'
  printf 'Packages installed by Moriarty are intentionally left installed by restore.\n'
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
