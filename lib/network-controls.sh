#!/usr/bin/env bash
# Opt-in authenticated time and firewall controls.
#
# Path discipline: reads performed for --check/preflight isolation resolve
# through hostpath (MORIARTY_ROOT). Writes in configure_*/enable_* use the
# real paths on purpose: apply never sets ROOT_PREFIX, and write_file
# refuses to run while it is set.

systemd_unit_enabled() {
  local state
  state=$(systemctl is-enabled "$1" 2>/dev/null || true)
  case "$state" in
    enabled | enabled-runtime | linked | linked-runtime) return 0 ;;
    *) return 1 ;;
  esac
}

capture_ufw_firewall_state() {
  local status state
  command -v ufw >/dev/null 2>&1 ||
    die 'ufw is unavailable; cannot capture the original firewall state'
  status=$(ufw status 2>&1) ||
    die "cannot capture the original UFW state: $status"
  if grep -Eq '^Status:[[:space:]]+active([[:space:]]|$)' <<<"$status"; then
    state=active
  elif grep -Eq '^Status:[[:space:]]+inactive([[:space:]]|$)' <<<"$status"; then
    state=inactive
  else
    die 'UFW returned an unrecognized status; refusing to enable firewall without a valid restore snapshot'
  fi
  printf '%s\n' "$state" >"$BACKUP_DIR/ufw-state.tsv"
  chmod 0600 "$BACKUP_DIR/ufw-state.tsv"
}

preflight_chrony_nts() {
  local unit
  for unit in ntpd.service ntpsec.service openntpd.service; do
    if systemctl is-active --quiet "$unit" || systemd_unit_enabled "$unit"; then
      die "cannot enable Chrony NTS while competing time service $unit is active or enabled"
    fi
  done
}

detect_firewall_state() {
  local unit status
  for unit in firewalld.service nftables.service iptables.service ip6tables.service; do
    if systemctl is-active --quiet "$unit" || systemd_unit_enabled "$unit"; then
      die "cannot enable UFW while competing firewall manager $unit is active or enabled"
    fi
  done

  if systemctl is-active --quiet ufw.service; then
    command -v ufw >/dev/null 2>&1 || die 'ufw.service is active but the ufw command is unavailable'
  fi
  if command -v ufw >/dev/null 2>&1; then
    status=$(ufw status 2>&1) || die "cannot inspect existing UFW state: $status"
    if grep -Eq '^Status:[[:space:]]+active([[:space:]]|$)' <<<"$status"; then
      FIREWALL_ALREADY_ACTIVE=1
      ok 'UFW is already active; existing firewall policy will not be changed'
    elif systemctl is-active --quiet ufw.service; then
      die 'ufw.service is active but UFW reports an inactive ruleset; refusing to reconcile an inconsistent state'
    fi
  fi
}

preflight_firewall_rules() {
  local added bad ruleset save_cmd rules
  ((FIREWALL_ALREADY_ACTIVE)) && return 0
  require_command nft
  require_command iptables-save
  require_command ip6tables-save

  if command -v ufw >/dev/null 2>&1; then
    added=$(ufw show added 2>&1) || die "cannot inspect existing UFW user rules: $added"
    bad=$(awk '
      /^Added user rules/ { body=1; next }
      body && /^[[:space:]]*$/ { next }
      body && /^[[:space:]]*#/ { next }
      body && NF { count++ }
      END { print count+0 }
    ' <<<"$added")
    ((bad == 0)) || die 'existing UFW user rules were found; refusing to overwrite or merge a user-managed ruleset'
  fi

  ruleset=$(nft list ruleset 2>&1) || die "cannot inspect the nftables ruleset: $ruleset"
  [[ -z "${ruleset//[[:space:]]/}" ]] ||
    die 'a non-empty nftables ruleset already exists; refusing to coexist with or flush it'

  for save_cmd in iptables-save ip6tables-save; do
    rules=$("$save_cmd" 2>&1) || die "cannot inspect $save_cmd: $rules"
    if ! awk '
      /^-A[[:space:]]/ || /^-N[[:space:]]/ { bad=1 }
      /^:[^[:space:]]+[[:space:]]+/ {
        chain=substr($1, 2)
        if (chain != "INPUT" && chain != "FORWARD" && chain != "OUTPUT" &&
            chain != "PREROUTING" && chain != "POSTROUTING") bad=1
        if ($2 != "ACCEPT") bad=1
      }
      END { exit bad }
    ' <<<"$rules"; then
      die "$save_cmd contains existing rules or non-ACCEPT policies; refusing to replace them"
    fi
  done
}

preflight_firewall_ssh() {
  local unit ssh_detected=0 state client_port server_ip server_port
  for unit in sshd.service sshd.socket; do
    if systemctl is-active --quiet "$unit" || systemd_unit_enabled "$unit"; then
      ssh_detected=1
    fi
  done
  if command -v ss >/dev/null 2>&1; then
    state=$(ss -H -lntp 2>/dev/null || true)
    grep -q 'sshd' <<<"$state" && ssh_detected=1
  fi
  ((ssh_detected)) || return 0

  [[ -n ${SSH_CONNECTION:-} ]] ||
    die 'an SSH server is active but SSH_CONNECTION is unavailable; refusing to risk a remote lockout. If you are connected remotely, preserve SSH_CONNECTION through sudo; if you are on a local console, temporarily stop sshd.service/sshd.socket and re-run.'
  local IFS=' '
  read -r SSH_PEER client_port server_ip server_port _ <<<"$SSH_CONNECTION"
  [[ -n "$SSH_PEER" && "$SSH_PEER" =~ ^[0-9A-Fa-f:.]+(%[A-Za-z0-9_.-]+)?$ ]] ||
    die 'SSH_CONNECTION contains an invalid client address; refusing to add an unsafe firewall exception'
  # UFW rejects scoped addresses (its validator passes the address to
  # inet_pton, which does not accept a %zone suffix), so hand it the bare
  # link-local address; it is only reachable on the local link anyway.
  SSH_PEER=${SSH_PEER%%\%*}
  [[ "${server_port:-}" =~ ^[0-9]{1,5}$ ]] ||
    die 'SSH_CONNECTION contains an invalid server port; refusing to enable the firewall'
  ((10#$server_port >= 1 && 10#$server_port <= 65535)) ||
    die 'SSH_CONNECTION server port is outside the valid range'
  SSH_PORT=$((10#$server_port))
}

build_chrony_candidate() {
  local output=$1 source=${2:-}
  [[ -n "$source" ]] || source=$(hostpath /etc/chrony.conf)
  [[ -f "$source" && ! -L "$source" ]] ||
    die '/etc/chrony.conf is missing, not a regular file or is a symlink; refusing to replace it'
  awk '
    BEGIN { inside=0; starts=0; ends=0; bad=0 }
    $0 == "# BEGIN MORIARTY NTS" {
      starts++
      if (inside || starts > 1) bad=1
      inside=1
      next
    }
    $0 == "# END MORIARTY NTS" {
      ends++
      if (!inside) bad=1
      inside=0
      next
    }
    !inside { print }
    END {
      if (inside || starts != ends || starts > 1 || bad) exit 2
    }
  ' "$source" >"$output" ||
    die 'Chrony configuration contains malformed or duplicated Moriarty NTS markers'
  cat >>"$output" <<'EOF'

# BEGIN MORIARTY NTS
# NTS authenticates these sources; unauthenticated sources are not selectable.
authselectmode require
server time.cloudflare.com iburst nts
server sth1.nts.netnod.se iburst nts
server gbg1.nts.netnod.se iburst nts
server svl1.nts.netnod.se iburst nts
# END MORIARTY NTS
EOF
  chronyd -p -f "$output" >/dev/null 2>&1 ||
    die 'chronyd rejected the candidate configuration; no host time settings were changed'
}

configure_chrony_nts() {
  local candidate=$1
  if systemctl is-active --quiet systemd-timesyncd.service ||
    systemd_unit_enabled systemd-timesyncd.service; then
    systemctl disable --now systemd-timesyncd.service ||
      die 'could not stop and disable systemd-timesyncd before enabling Chrony'
  fi
  write_file /etc/chrony.conf <"$candidate"
  systemctl restart chronyd.service ||
    die 'could not restart chronyd.service with the new NTS configuration'
  systemctl enable chronyd.service ||
    die 'could not enable chronyd.service for boot persistence'
  systemctl is-active --quiet chronyd.service ||
    die 'chronyd.service is not active after configuration'
  ok 'Chrony enabled with NTS-only source selection; run --audit-time to verify live NTS authentication'
}

build_ufw_defaults_candidate() {
  local output=$1 source=${2:-}
  [[ -n "$source" ]] || source=$(hostpath /etc/default/ufw)
  if [[ -L "$source" || (-e "$source" && ! -f "$source") ]]; then
    die '/etc/default/ufw is not a regular file; refusing to replace it'
  fi
  if [[ -f "$source" ]]; then
    awk '
      BEGIN { seen=0; bad=0 }
      /^[[:space:]]*IPV6[[:space:]]*=/ {
        seen++
        if (seen > 1) { bad=1; next }
        print "IPV6=yes"
        next
      }
      { print }
      END {
        if (bad) exit 2
        if (!seen) print "IPV6=yes"
      }
    ' "$source" >"$output" ||
      die '/etc/default/ufw contains duplicate IPV6 settings; refusing an ambiguous edit'
  else
    printf 'IPV6=yes\n' >"$output"
  fi
}

enable_firewall_profile() {
  local defaults_candidate status rules_file
  if ((FIREWALL_ALREADY_ACTIVE)); then
    ok 'existing UFW firewall left untouched'
    return 0
  fi

  defaults_candidate=$(mktemp "$BACKUP_DIR/ufw-defaults.XXXXXX") ||
    die 'cannot create UFW defaults candidate'
  register_temp "$defaults_candidate"
  build_ufw_defaults_candidate "$defaults_candidate"
  write_file /etc/default/ufw <"$defaults_candidate"

  # Snapshot every file UFW enable/default/allow commands may modify.
  backup_path /etc/ufw/ufw.conf
  backup_path /etc/ufw/user.rules
  backup_path /etc/ufw/user6.rules
  for rules_file in \
    /etc/ufw/before.rules /etc/ufw/after.rules \
    /etc/ufw/before6.rules /etc/ufw/after6.rules; do
    [[ -f "$rules_file" ]] && backup_path "$rules_file"
  done

  ufw default deny incoming ||
    die 'could not set UFW default deny incoming policy'
  ufw default allow outgoing ||
    die 'could not set UFW default allow outgoing policy'
  ufw default deny routed ||
    die 'could not set UFW default deny routed policy'

  if [[ -n "$SSH_PEER" && -n "$SSH_PORT" ]]; then
    ufw allow in from "$SSH_PEER" to any port "$SSH_PORT" proto tcp ||
      die 'could not add the source-restricted SSH exception; firewall was not enabled'
  fi

  systemctl enable ufw.service ||
    die 'could not enable ufw.service for boot persistence'
  ufw --force enable ||
    die 'UFW failed to enable; rollback will restore the previous rules and service state'
  systemctl start ufw.service ||
    die 'could not start ufw.service for boot persistence'
  status=$(ufw status verbose 2>&1) ||
    die "could not verify UFW after enabling: $status"
  grep -Eq '^Status:[[:space:]]+active([[:space:]]|$)' <<<"$status" ||
    die 'UFW does not report an active ruleset after enabling'
  grep -Eq 'Default:[[:space:]]+deny \(incoming\), allow \(outgoing\), deny \(routed\)' <<<"$status" ||
    die 'UFW active policies do not match the requested conservative profile'
  grep -Eq '^[[:space:]]*IPV6=yes([[:space:]]*(#.*)?)?$' "$(hostpath /etc/default/ufw)" ||
    die 'UFW IPv6 support is not enabled in /etc/default/ufw'
  ok 'UFW enabled: deny incoming, allow outgoing, deny routed; IPv4 and IPv6 enabled'
}

verify_chrony_nts() {
  local authdata config
  config=$(hostpath /etc/chrony.conf)
  report_section 'Chrony NTS'
  if ! systemctl is-active --quiet chronyd.service; then
    record_status 'mismatch' 'chronyd.service is not active'
    return 0
  fi
  if ! grep -Fq 'authselectmode require' "$config" ||
    ! grep -Fq 'server time.cloudflare.com iburst nts' "$config"; then
    record_status 'mismatch' '/etc/chrony.conf is missing the managed NTS-only policy'
    return 0
  fi
  report_line 'applied' 'chronyd.service is active with authselectmode require'
  if authdata=$(chronyc -n authdata 2>/dev/null); then
    if awk 'NR > 2 && $2 == "NTS" && $3 ~ /^[0-9]+$/ && $3 > 0 && $4 ~ /^[0-9]+$/ && $4 > 0 && $5 ~ /^[0-9]+$/ && $5 > 0 { found=1 } END { exit !found }' <<<"$authdata"; then
      report_line 'applied' 'Chrony reports an NTS source with a successful NTS-KE key'
    else
      record_status 'warning' 'Chrony has not yet reported a successful NTS key establishment; check connectivity, RTC time and --audit-time'
    fi
  else
    record_status 'warning' 'chronyc authdata is unavailable; run --check with privileges to verify NTS authentication'
  fi
}

detect_existing_ufw() {
  local status
  FIREWALL_ALREADY_ACTIVE=0
  command -v ufw >/dev/null 2>&1 || return 0
  status=$(ufw status 2>/dev/null) || return 0
  if grep -Eq '^Status:[[:space:]]+active([[:space:]]|$)' <<<"$status"; then
    FIREWALL_ALREADY_ACTIVE=1
  fi
}

verify_firewall_profile() {
  local status
  report_section 'UFW firewall'
  if ! command -v ufw >/dev/null 2>&1; then
    record_status 'missing' 'ufw command is not installed'
    return 0
  fi
  if ((FIREWALL_ALREADY_ACTIVE && CHECK_ONLY == 0)); then
    report_line 'info' 'UFW was already active and was not modified'
    return 0
  fi
  if ! status=$(ufw status verbose 2>&1); then
    record_status 'mismatch' "cannot read UFW status: $status"
    return 0
  fi
  if grep -Eq '^Status:[[:space:]]+active([[:space:]]|$)' <<<"$status" &&
    grep -Eq 'Default:[[:space:]]+deny \(incoming\), allow \(outgoing\), deny \(routed\)' <<<"$status" &&
    grep -Eq '^[[:space:]]*IPV6=yes([[:space:]]*(#.*)?)?$' "$(hostpath /etc/default/ufw)"; then
    report_line 'applied' 'UFW is active with the requested IPv4/IPv6 default policies'
  else
    record_status 'mismatch' 'UFW state, policies or IPv6 defaults do not match the managed profile'
  fi
}
