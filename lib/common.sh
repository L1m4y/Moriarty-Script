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

print_indented_excerpt() {
  local output=$1 limit=${2:-8}
  [[ -n "$output" ]] || return 0
  printf '%s\n' "$output" | awk -v limit="$limit" '
    NR <= limit { print "    " $0 }
    END {
      if (NR > limit) printf "    ... (%d additional line(s))\n", NR - limit
    }
  '
}

ufw_saved_state() {
  local file="$BACKUP_DIR/ufw-state.tsv" state
  if [[ ! -f "$file" ]]; then
    printf 'unknown\n'
    return 0
  fi
  IFS= read -r state <"$file" || return 1
  case "$state" in
    active | inactive) printf '%s\n' "$state" ;;
    *) return 1 ;;
  esac
}

# Moriarty only manages ufw.service when UFW was inactive before apply.
# When the firewall was already active, Moriarty left the service untouched,
# so restore must not stop, disable or otherwise revert later user changes
# to it either; verify/restore of the rules happens in
# restore_ufw_firewall_state and in the managed-file manifest instead.
skip_ufw_service_restore() {
  [[ "$1" == ufw.service ]] || return 1
  local saved_state
  saved_state=$(ufw_saved_state) || saved_state=unknown
  [[ "$saved_state" != inactive ]]
}

restore_ufw_firewall_state() {
  local saved_state status
  ((DRY_RUN)) && return 0
  saved_state=$(ufw_saved_state) || {
    warn 'invalid UFW state snapshot; leaving the live firewall untouched'
    return 1
  }
  # Only disable rules when Moriarty recorded that UFW was inactive before apply.
  # Missing snapshots are legacy backups and must not be used to infer firewall state.
  [[ "$saved_state" == inactive ]] || return 0
  command -v ufw >/dev/null 2>&1 || return 0
  status=$(ufw status 2>&1) || {
    warn "cannot inspect UFW while restoring its saved state: $status"
    return 1
  }
  if grep -Eq '^Status:[[:space:]]+active([[:space:]]|$)' <<<"$status"; then
    ufw --force disable || {
      warn 'could not disable UFW rules while restoring the original inactive firewall state'
      return 1
    }
  fi
}

restore_valid_base64_field() {
  local encoded=$1 roundtrip
  [[ "$encoded" =~ ^([A-Za-z0-9+/]{4})*([A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$ ]] || return 1
  roundtrip=$(printf '%s' "$encoded" | base64 -d 2>/dev/null | base64 -w0) || return 1
  [[ "$roundtrip" == "$encoded" ]]
}

# Validate both NetworkManager snapshots before either one is replayed.
validate_networkmanager_snapshots() {
  local file uuid dns4 ignore4 dns6 ignore6 method4 method6 eap encoded decoded_value field row_key
  local -A seen_profiles=() seen_identity=()
  file="$BACKUP_DIR/networkmanager-profiles.tsv"
  if [[ -f "$file" ]]; then
    awk -F '|' 'NF != 8 || $1 == "" { bad=1 } END { exit bad }' "$file" || {
      warn 'malformed NetworkManager profile snapshot: expected 8 fields'
      return 1
    }
    while IFS='|' read -r uuid dns4 ignore4 dns6 ignore6 method4 method6 eap ||
      [[ -n "${uuid:-}${dns4:-}${ignore4:-}${dns6:-}${ignore6:-}${method4:-}${method6:-}${eap:-}" ]]; do
      if [[ -z "${uuid:-}" ]] || [[ ! "$uuid" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; then
        warn 'invalid UUID in NetworkManager profile snapshot'
        return 1
      fi
      if [[ -n ${seen_profiles[$uuid]:-} ]]; then
        warn "duplicate NetworkManager profile snapshot: $uuid"
        return 1
      fi
      seen_profiles["$uuid"]=1
      for encoded in "$dns4" "$ignore4" "$dns6" "$ignore6" "$method4" "$method6" "$eap"; do
        if ! restore_valid_base64_field "$encoded"; then
          warn "invalid base64 value in NetworkManager profile snapshot for $uuid"
          return 1
        fi
      done
      decoded_value=$(printf '%s' "$ignore4" | base64 -d 2>/dev/null) || {
        warn "invalid IPv4 DNS policy for $uuid"
        return 1
      }
      if [[ "$decoded_value" != yes && "$decoded_value" != no ]]; then
        warn "invalid IPv4 DNS policy for $uuid"
        return 1
      fi
      decoded_value=$(printf '%s' "$ignore6" | base64 -d 2>/dev/null) || {
        warn "invalid IPv6 DNS policy for $uuid"
        return 1
      }
      if [[ "$decoded_value" != yes && "$decoded_value" != no ]]; then
        warn "invalid IPv6 DNS policy for $uuid"
        return 1
      fi
    done <"$file"
  fi
  file="$BACKUP_DIR/networkmanager-identity.tsv"
  if [[ -f "$file" ]]; then
    awk -F '|' 'NF != 3 || $1 == "" || $2 == "" { bad=1 } END { exit bad }' "$file" || {
      warn 'malformed NetworkManager identity snapshot: expected 3 fields'
      return 1
    }
    while IFS='|' read -r uuid field encoded || [[ -n "${uuid:-}${field:-}${encoded:-}" ]]; do
      if [[ -z "${uuid:-}" ]] || [[ ! "$uuid" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; then
        warn 'invalid UUID in NetworkManager identity snapshot'
        return 1
      fi
      if ! restore_networkmanager_identity_field_allowed "$field"; then
        warn "unexpected NetworkManager field in identity backup: $field"
        return 1
      fi
      row_key="$uuid|$field"
      if [[ -n ${seen_identity[$row_key]:-} ]]; then
        warn "duplicate NetworkManager identity snapshot: $uuid/$field"
        return 1
      fi
      seen_identity["$row_key"]=1
      if ! restore_valid_base64_field "$encoded"; then
        warn "invalid base64 identity value for $uuid/$field"
        return 1
      fi
    done <"$file"
  fi
  return 0
}

restore_networkmanager_profiles() {
  local file="$BACKUP_DIR/networkmanager-profiles.tsv"
  local uuid dns4_b64 ignore4_b64 dns6_b64 ignore6_b64
  local dns4 ignore4 dns6 ignore6 status=0
  [[ -f "$file" ]] || {
    warn 'No saved NetworkManager profile state; skipping.'
    return 0
  }
  validate_networkmanager_snapshots || return 1
  command -v nmcli >/dev/null 2>&1 || {
    warn 'nmcli is unavailable; cannot restore per-profile DNS values.'
    return 1
  }
  while IFS='|' read -r uuid dns4_b64 ignore4_b64 dns6_b64 ignore6_b64 _ _ _ || [[ -n "${uuid:-}${dns4_b64:-}${ignore4_b64:-}${dns6_b64:-}${ignore6_b64:-}" ]]; do
    [[ -n "$uuid" ]] || continue
    if [[ ! "$uuid" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; then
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
  validate_networkmanager_snapshots || return 1
  command -v nmcli >/dev/null 2>&1 || {
    warn 'nmcli is unavailable; cannot restore per-profile identity values.'
    return 1
  }
  while IFS='|' read -r uuid field value_b64 || [[ -n "${uuid:-}${field:-}${value_b64:-}" ]]; do
    [[ -n "$uuid" ]] || continue
    if [[ ! "$uuid" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; then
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
  while IFS=$'\t' read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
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
  local unit enabled active fragment_b64 fragment_path current_enabled status=0 restore_pass
  [[ -f "$file" ]] || {
    warn 'No systemd service-state snapshot; service states cannot be restored exactly.'
    return 0
  }
  command -v systemctl >/dev/null 2>&1 || {
    warn 'systemctl is unavailable; skipping unit-state restoration.'
    return 1
  }
  while IFS=$'\t' read -r unit enabled active fragment_b64 || [[ -n "${unit:-}${enabled:-}${active:-}${fragment_b64:-}" ]]; do
    [[ -n "$unit" ]] || continue
    skip_ufw_service_restore "$unit" && continue
    if ! restore_systemd_unit_allowed "$unit"; then
      warn "unexpected systemd unit in backup: $unit"
      status=1
      continue
    fi
    [[ "$enabled" == not-found ]] && continue
    current_enabled=$(systemctl is-enabled "$unit" 2>/dev/null || true)
    case "$current_enabled" in
      masked | masked-runtime)
        run systemctl unmask "$unit" || {
          warn "could not remove persistent mask from $unit"
          status=1
          continue
        }
        run systemctl unmask --runtime "$unit" || {
          warn "could not remove runtime mask from $unit"
          status=1
          continue
        }
        ;;
    esac
    case "$enabled" in
      linked | linked-runtime)
        if [[ -z "$fragment_b64" ]]; then
          current_enabled=$(systemctl is-enabled "$unit" 2>/dev/null || true)
          if [[ "$current_enabled" == "$enabled" ]]; then
            continue
          fi
          warn "cannot restore linked state for $unit; the backup has no source path"
          status=1
          continue
        fi
        fragment_path=$(printf '%s' "$fragment_b64" | base64 -d 2>/dev/null) || {
          warn "could not decode linked unit path for $unit"
          status=1
          continue
        }
        if [[ "$fragment_path" != /* || ! -f "$fragment_path" ]]; then
          warn "linked unit source path is unavailable for $unit"
          status=1
          continue
        fi
        current_enabled=$(systemctl is-enabled "$unit" 2>/dev/null || true)
        case "$current_enabled" in
          enabled | enabled-runtime | linked | linked-runtime)
            run systemctl disable "$unit" || {
              warn "could not clear existing enablement for linked unit $unit"
              status=1
              continue
            }
            run systemctl disable --runtime "$unit" || {
              warn "could not clear runtime enablement for linked unit $unit"
              status=1
              continue
            }
            ;;
        esac
        if [[ "$enabled" == linked-runtime ]]; then
          if run systemctl link --runtime "$fragment_path"; then
            run systemctl daemon-reload || {
              warn "could not reload systemd after restoring $unit"
              status=1
            }
          else
            warn "could not restore runtime link for $unit"
            status=1
          fi
        else
          if run systemctl link "$fragment_path"; then
            run systemctl daemon-reload || {
              warn "could not reload systemd after restoring $unit"
              status=1
            }
          else
            warn "could not restore link for $unit"
            status=1
          fi
        fi
        continue
        ;;
    esac
    case "$enabled" in
      masked | masked-runtime)
        # The unit was unmasked above when it was masked, but a unit that
        # is already active needs no start: starting a masked unit fails
        # even when it kept running after being masked without --now.
        if [[ "$active" == active ]] &&
          ! systemctl is-active --quiet "$unit" 2>/dev/null; then
          run systemctl start "$unit" || {
            warn "could not start $unit before restoring its mask"
            status=1
          }
        fi
        ;;
    esac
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
      static | indirect | generated | transient | alias | linked | linked-runtime | '') ;;
      *)
        warn "unrecognized enable state '$enabled' for $unit; leaving it unchanged"
        status=1
        ;;
    esac
  done <"$file"

  # Restore socket units before other units: stopping a socket also stops
  # its service, while stopping the service first leaves the socket able
  # to reactivate it on demand ("can still be activated by ..."). Starting
  # the socket first is likewise the correct order for activation.
  for restore_pass in socket other; do
    while IFS=$'\t' read -r unit enabled active fragment_b64 || [[ -n "${unit:-}${enabled:-}${active:-}${fragment_b64:-}" ]]; do
      [[ -n "$unit" ]] || continue
      case "$unit" in
        *.socket) [[ "$restore_pass" == socket ]] || continue ;;
        *) [[ "$restore_pass" == other ]] || continue ;;
      esac
      skip_ufw_service_restore "$unit" && continue
      restore_systemd_unit_allowed "$unit" || continue
      [[ "$enabled" == not-found || "$active" == not-found ]] && continue
      case "$active" in
        active)
          case "$enabled" in
            masked | masked-runtime) ;;
            *) run systemctl start "$unit" || {
              warn "could not start $unit"
              status=1
            } ;;
          esac
          ;;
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
  done
  return "$status"
}
