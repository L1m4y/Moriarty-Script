#!/usr/bin/env bash
# Shared runtime helpers and restore operations for both Moriarty entry points.

TEMP_FILES=()

register_temp() {
  TEMP_FILES+=("$1")
}

cleanup_temps() {
  local temporary
  for temporary in "${TEMP_FILES[@]}"; do
    rm -f -- "$temporary" 2>/dev/null || true
  done
}

log() {
  printf '%s\n' "$*"
}

ok() {
  printf '  %s[OK]%s %s\n' "$GREEN" "$RESET" "$*"
}

warn() {
  if [[ ${WARNINGS+x} ]]; then
    WARNINGS=$((WARNINGS + 1))
  fi
  printf '  %s[!]%s %s\n' "$YELLOW" "$RESET" "$*" >&2
}

die() {
  printf '  %s[FAIL]%s %s\n' "$RED" "$RESET" "$*" >&2
  exit 1
}

run() {
  if ((DRY_RUN)); then
    printf '  [dry-run]'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

restore_networkmanager_profiles() {
  local file="$BACKUP_DIR/networkmanager-profiles.tsv"
  local uuid dns4_b64 ignore4_b64 dns6_b64 ignore6_b64
  local dns4 ignore4 dns6 ignore6 status=0
  [[ -f "$file" ]] || {
    warn 'No saved NetworkManager profile state; skipping.'
    return 0
  }
  command -v nmcli >/dev/null 2>&1 || {
    warn 'nmcli is unavailable; cannot restore per-profile DNS values.'
    return 1
  }
  while IFS='|' read -r uuid dns4_b64 ignore4_b64 dns6_b64 ignore6_b64 _ _ _ ||
    [[ -n "${uuid:-}${dns4_b64:-}${ignore4_b64:-}${dns6_b64:-}${ignore6_b64:-}" ]]; do
    [[ -n "$uuid" ]] || continue
    if [[ ! "$uuid" =~ ^[0-9a-fA-F-]{36}$ ]]; then
      warn "invalid UUID in profile backup: $uuid"
      status=1
      continue
    fi
    if ! dns4=$(printf '%s' "$dns4_b64" | base64 -d 2>/dev/null); then
      warn "invalid base64 DNS4 value for $uuid"
      status=1
      continue
    fi
    if ! ignore4=$(printf '%s' "$ignore4_b64" | base64 -d 2>/dev/null); then
      warn "invalid base64 IPv4 policy for $uuid"
      status=1
      continue
    fi
    if ! dns6=$(printf '%s' "$dns6_b64" | base64 -d 2>/dev/null); then
      warn "invalid base64 DNS6 value for $uuid"
      status=1
      continue
    fi
    if ! ignore6=$(printf '%s' "$ignore6_b64" | base64 -d 2>/dev/null); then
      warn "invalid base64 IPv6 policy for $uuid"
      status=1
      continue
    fi
    if ! run nmcli connection modify "$uuid" \
      ipv4.dns "$dns4" ipv4.ignore-auto-dns "$ignore4" \
      ipv6.dns "$dns6" ipv6.ignore-auto-dns "$ignore6"; then
      warn "could not restore NetworkManager profile $uuid"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_networkmanager_identity() {
  local file="$BACKUP_DIR/networkmanager-identity.tsv"
  local uuid field value_b64 value status=0
  [[ -f "$file" ]] || return 0
  command -v nmcli >/dev/null 2>&1 || {
    warn 'nmcli is unavailable; cannot restore per-profile identity values.'
    return 1
  }
  while IFS='|' read -r uuid field value_b64 ||
    [[ -n "${uuid:-}${field:-}${value_b64:-}" ]]; do
    [[ -n "$uuid" ]] || continue
    if [[ ! "$uuid" =~ ^[0-9a-fA-F-]{36}$ ]]; then
      warn "invalid UUID in identity backup: $uuid"
      status=1
      continue
    fi
    if ! restore_networkmanager_identity_field_allowed "$field"; then
      warn "unexpected NetworkManager field in identity backup: $field"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$value_b64" | base64 -d 2>/dev/null); then
      warn "invalid base64 identity value for $uuid/$field"
      status=1
      continue
    fi
    if ! run nmcli connection modify "$uuid" "$field" "$value"; then
      warn "could not restore $field on profile $uuid"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_sysctl_runtime() {
  local file="$BACKUP_DIR/sysctl-runtime.tsv"
  local key encoded value status=0
  [[ -f "$file" ]] || {
    warn 'No sysctl runtime snapshot; persistent files were restored only.'
    return 0
  }
  command -v sysctl >/dev/null 2>&1 || {
    warn 'sysctl is unavailable; runtime values were not restored.'
    return 1
  }
  while IFS=
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active ||
    [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=$'\t' read -r unit enabled active; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
    [[ -n "$key" ]] || continue
    if ! restore_sysctl_key_allowed "$key"; then
      warn "unexpected sysctl key in backup: $key"
      status=1
      continue
    fi
    if ! value=$(printf '%s' "$encoded" | base64 -d 2>/dev/null); then
      warn "invalid sysctl snapshot for $key"
      status=1
      continue
    fi
    if ! run sysctl -w "$key=$value"; then
      warn "could not restore runtime sysctl $key (a reboot may be required)"
      status=1
    fi
  done <"$file"
  return "$status"
}

restore_systemd_states() {
  local file="$BACKUP_DIR/systemd-units.tsv"
  local unit enabled active status=0
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    case "$enabled" in
      enabled) run systemctl enable "$unit" || {
        warn "could not enable $unit"
        status=1
      } ;;
      enabled-runtime) run systemctl enable --runtime "$unit" || {
        warn "could not runtime-enable $unit"
        status=1
      } ;;
      disabled) run systemctl disable "$unit" || {
        warn "could not disable $unit"
        status=1
      } ;;
      disabled-runtime) run systemctl disable --runtime "$unit" || {
        warn "could not runtime-disable $unit"
        status=1
      } ;;
      masked) run systemctl mask "$unit" || {
        warn "could not mask $unit"
        status=1
      } ;;
      masked-runtime) run systemctl mask --runtime "$unit" || {
        warn "could not runtime-mask $unit"
        status=1
      } ;;
      not-found) run systemctl disable "$unit" || {
        warn "could not disable missing $unit"
        status=1
      } ;;
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  while IFS=
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
\t' read -r unit enabled active || [[ -n "\${unit:-}\${enabled:-}\${active:-}" ]]; do
    [[ -n "$unit" ]] || continue
    restore_systemd_unit_allowed "$unit" || continue
    case "$active" in
      active) run systemctl start "$unit" || {
        warn "could not start $unit"
        status=1
      } ;;
      inactive | failed | unknown | not-found | '') run systemctl stop "$unit" || {
        warn "could not stop $unit"
        status=1
      } ;;
      *)
        warn "unrecognized active state '$active' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"
  return "$status"
}
