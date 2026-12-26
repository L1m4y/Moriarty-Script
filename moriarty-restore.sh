#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Restore a backup created by moriarty.sh.
#
# The restored paths are limited to a fixed allow-list; a MANIFEST alone can
# never select arbitrary files. v2 manifests are checksummed; v1 manifests
# are accepted with a warning.

set -Eeuo pipefail
IFS=$'\n\t'
export LC_ALL=C

PROG=${0##*/}
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=lib/restore-policy.sh
source "$SCRIPT_DIR/lib/restore-policy.sh"
VERSION='2.4.12'

DRY_RUN=0
ASSUME_YES=0
LIST_ONLY=0
USE_COLOR=1
BACKUP_DIR=''
LOCK_FILE='/run/lock/moriarty.lock'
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
trap cleanup_temps EXIT

usage() {
  cat <<EOF
$PROG $VERSION - restore a Moriarty backup

Usage: sudo ./$PROG [options] [backup-directory]

Options:
  -h, --help       Show this help and exit
  -V, --version   Show version and exit
  -n, --dry-run    Show what would be restored without writing
  -l, --list       List available backups
  -y, --yes        Skip the confirmation prompt
  --no-color       Disable colored output

If no directory is supplied, the newest /root/moriarty-backup.* directory is
selected.
EOF
}

valid_base64_field() {
  local encoded=$1 decoded
  [[ "$encoded" =~ ^([A-Za-z0-9+/]{4})*([A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$ ]] ||
    return 1
  decoded=$(printf '%s' "$encoded" | base64 -d 2>/dev/null) || return 1
  [[ "$(printf '%s' "$decoded" | base64 -w0)" == "$encoded" ]]
}

validate_auxiliary_snapshots() {
  local file uuid field encoded dns4 ignore4 dns6 ignore6
  local key unit enabled active tab row_key
  local -A seen_profiles=() seen_identity=() seen_sysctl=() seen_units=()
  tab=$(printf '\011')

  file="$BACKUP_DIR/networkmanager-profiles.tsv"
  if [[ -f "$file" ]]; then
    awk -F '|' 'NF != 8 { bad=1 } END { exit bad }' "$file" ||
      die "malformed NetworkManager profile snapshot: expected 8 fields"
    while IFS='|' read -r uuid dns4 ignore4 dns6 ignore6 _ _ _ ||
      [[ -n "${uuid:-}${dns4:-}${ignore4:-}${dns6:-}${ignore6:-}" ]]; do
      [[ -n "${uuid:-}" ]] || continue
      [[ "$uuid" =~ ^[0-9a-fA-F-]{36}$ ]] ||
        die "invalid UUID in NetworkManager profile snapshot: $uuid"
      [[ -z ${seen_profiles[$uuid]:-} ]] ||
        die "duplicate NetworkManager profile snapshot: $uuid"
      seen_profiles["$uuid"]=1
      for encoded in "$dns4" "$ignore4" "$dns6" "$ignore6"; do
        valid_base64_field "$encoded" ||
          die "invalid base64 value in NetworkManager profile snapshot for $uuid"
      done
    done <"$file"
  fi

  file="$BACKUP_DIR/networkmanager-identity.tsv"
  if [[ -f "$file" ]]; then
    awk -F '|' 'NF != 3 { bad=1 } END { exit bad }' "$file" ||
      die "malformed NetworkManager identity snapshot: expected 3 fields"
    while IFS='|' read -r uuid field encoded ||
      [[ -n "${uuid:-}${field:-}${encoded:-}" ]]; do
      [[ -n "${uuid:-}" ]] || continue
      [[ "$uuid" =~ ^[0-9a-fA-F-]{36}$ ]] ||
        die "invalid UUID in NetworkManager identity snapshot: $uuid"
      restore_networkmanager_identity_field_allowed "$field" ||
        die "unexpected NetworkManager field in identity backup: $field"
      row_key="$uuid|$field"
      [[ -z ${seen_identity[$row_key]:-} ]] ||
        die "duplicate NetworkManager identity snapshot: $uuid/$field"
      seen_identity["$row_key"]=1
      valid_base64_field "$encoded" ||
        die "invalid base64 identity value for $uuid/$field"
    done <"$file"
  fi

  file="$BACKUP_DIR/sysctl-runtime.tsv"
  if [[ -f "$file" ]]; then
    awk -F '\t' 'NF != 2 { bad=1 } END { exit bad }' "$file" ||
      die "malformed runtime sysctl snapshot: expected 2 fields"
    while IFS="$tab" read -r key encoded || [[ -n "${key:-}${encoded:-}" ]]; do
      [[ -n "${key:-}" ]] || continue
      restore_sysctl_key_allowed "$key" ||
        die "unexpected sysctl key in backup: $key"
      [[ -z ${seen_sysctl[$key]:-} ]] ||
        die "duplicate runtime sysctl snapshot: $key"
      seen_sysctl["$key"]=1
      valid_base64_field "$encoded" ||
        die "invalid sysctl snapshot for $key"
    done <"$file"
  fi

  file="$BACKUP_DIR/systemd-units.tsv"
  if [[ -f "$file" ]]; then
    awk -F '\\t' 'NF != 3 { bad=1 } END { exit bad }' "$file" ||
      die "malformed systemd unit snapshot: expected 3 fields"
    while IFS="$tab" read -r unit enabled active ||
      [[ -n "${unit:-}${enabled:-}${active:-}" ]]; do
      [[ -n "${unit:-}" ]] || continue
      restore_systemd_unit_allowed "$unit" ||
        die "unexpected systemd unit in backup: $unit"
      [[ -z ${seen_units[$unit]:-} ]] ||
        die "duplicate systemd unit snapshot: $unit"
      seen_units["$unit"]=1
      case "$enabled" in
        enabled | enabled-runtime | linked | linked-runtime | masked | masked-runtime | static | indirect | disabled | generated | transient | alias | bad | not-found) ;;
        *) die "invalid systemd enable state '$enabled' for $unit" ;;
      esac
      case "$active" in
        active | inactive | failed | activating | deactivating | reloading | maintenance | refreshing | unknown) ;;
        *) die "invalid systemd active state '$active' for $unit" ;;
      esac
    done <"$file"
  fi
}

main() {
  local candidate newest found manifest_version=1
  local -a entries=()
  local -A seen_paths=()
  local action path checksum extra relative saved parent parent_real
  local entries_file state_file state_mode target temporary lock_file backup_parent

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
      -l | --list) LIST_ONLY=1 ;;
      -y | --yes) ASSUME_YES=1 ;;
      --no-color) USE_COLOR=0 ;;
      -*) die "unknown option: $1 (try --help)" ;;
      *)
        [[ -z "$BACKUP_DIR" ]] || die 'only one backup directory may be supplied'
        BACKUP_DIR=$1
        ;;
    esac
    shift
  done

  if ((USE_COLOR == 0)); then
    RED=''
    GREEN=''
    YELLOW=''
    BOLD=''
    RESET=''
  fi

  if [[ -n ${MORIARTY_ROOT:-} ]]; then
    command -v realpath >/dev/null 2>&1 || die 'realpath is required'
    [[ -d "$MORIARTY_ROOT" ]] || die "MORIARTY_ROOT is not a directory: $MORIARTY_ROOT"
    ROOT_PREFIX=$(realpath -e -- "$MORIARTY_ROOT") || die 'cannot resolve MORIARTY_ROOT'
    [[ "$ROOT_PREFIX" == '/' ]] && ROOT_PREFIX=''
  fi

  local backup_root="${ROOT_PREFIX}/root"

  if ((LIST_ONLY)); then
    found=0
    for candidate in "$backup_root"/moriarty-backup.*; do
      [[ -d "$candidate" && ! -L "$candidate" ]] || continue
      printf '%s\n' "$candidate"
      found=1
    done
    ((found)) || log 'No Moriarty backups found.'
    exit 0
  fi

  # Acquire the shared apply/restore lock before reading any backup metadata.
  # This prevents observing a manifest or snapshot while the apply transaction
  # is still creating or updating it.
  if ((DRY_RUN == 0)); then
    ((EUID == 0)) || die "run as root: sudo ./$PROG ${BACKUP_DIR:-}"
    lock_file="${ROOT_PREFIX}${LOCK_FILE}"
    install -d -m 0755 -- "$(dirname -- "$lock_file")"
    exec 9>"$lock_file" ||
      die 'cannot open the Moriarty lock file'
    flock -n 9 || die 'another Moriarty process (apply or restore) is already running'
  fi

  if [[ -z "$BACKUP_DIR" ]]; then
    newest=''
    for candidate in "$backup_root"/moriarty-backup.*; do
      [[ -d "$candidate" && ! -L "$candidate" ]] || continue
      if [[ -z "$newest" || "$candidate" -nt "$newest" ]]; then
        newest=$candidate
      fi
    done
    BACKUP_DIR=$newest
  fi

  [[ -n "$BACKUP_DIR" && -d "$BACKUP_DIR" ]] ||
    die 'no valid backup directory found'
  [[ ! -L "$BACKUP_DIR" ]] || die 'backup directory must not be a symbolic link'
  command -v realpath >/dev/null 2>&1 || die 'realpath is required'
  command -v stat >/dev/null 2>&1 || die 'stat is required'
  command -v sha256sum >/dev/null 2>&1 || die 'sha256sum is required'
  BACKUP_DIR=$(realpath -e -- "$BACKUP_DIR") || die 'cannot resolve backup directory'
  backup_parent=${BACKUP_DIR%/*}
  [[ "$backup_parent" == "$backup_root" ]] ||
    die "backup must be a direct $backup_root/moriarty-backup.* directory"
  [[ "${BACKUP_DIR##*/}" == moriarty-backup.* ]] ||
    die 'backup directory name must begin with moriarty-backup.'

  [[ $(stat -c '%u' "$BACKUP_DIR") == 0 ]] || die 'backup directory is not owned by root'
  backup_mode=$(stat -c '%a' "$BACKUP_DIR")
  (((8#$backup_mode & 077) == 0)) ||
    die 'backup directory permissions are too broad; expected 0700 or stricter'

  MANIFEST="$BACKUP_DIR/MANIFEST"
  [[ -f "$MANIFEST" && ! -L "$MANIFEST" ]] || die 'MANIFEST is missing or is not a regular file'
  [[ $(stat -c '%u' "$MANIFEST") == 0 ]] || die 'MANIFEST is not owned by root'
  manifest_mode=$(stat -c '%a' "$MANIFEST")
  (((8#$manifest_mode & 077) == 0)) ||
    die 'MANIFEST permissions are too broad; expected 0600 or stricter'

  if ((ASSUME_YES == 0 && DRY_RUN == 0)); then
    [[ -t 0 ]] || die 'non-interactive shell: use --yes'
    read -r -p 'Restore this backup and overwrite the managed configuration files? [y/N] ' answer
    [[ "$answer" =~ ^([yY]|[yY][eE][sS])$ ]] || {
      log 'Aborted.'
      exit 1
    }
  fi

  log "Backup selected: $BACKUP_DIR"

  if [[ $(head -n 1 -- "$MANIFEST") == '# moriarty-manifest-v2' ]]; then
    manifest_version=2
  else
    manifest_version=1
    warn 'This is a v1 manifest without checksums; continuing without payload verification.'
  fi

  # Validate every manifest entry before changing anything.
  entries_file=$(mktemp "$BACKUP_DIR/.manifest.entries.XXXXXX") ||
    die "cannot create temporary manifest file"
  register_temp "$entries_file"
  if ((manifest_version == 2)); then
    tail -n +2 "$MANIFEST" >"$entries_file" || die 'cannot read manifest'
    if ! awk -F '\t' '
      NF != 3 || $1 == "" || $2 == "" || $3 == "" { bad = 1 }
      END { exit bad }
    ' "$entries_file"; then
      die 'malformed MANIFEST entry: expected 3 non-empty tab-separated columns'
    fi
  else
    cat "$MANIFEST" >"$entries_file" || die 'cannot read manifest'
    if ! awk -F '\t' '
      (NF != 2 && NF != 3) || $1 == "" || $2 == "" { bad = 1 }
      END { exit bad }
    ' "$entries_file"; then
      die 'malformed v1 MANIFEST entry'
    fi
  fi
  while IFS=
    [[ -n "${action:-}" ]] || continue
    [[ "$action" == modified || "$action" == created ]] || die "unknown MANIFEST action: $action"
    allowed_path "$path" || die "MANIFEST path is not allowed: $path"
    if [[ -n ${seen_paths["$path"]:-} ]]; then
      die "duplicate MANIFEST path: $path"
    fi
    seen_paths["$path"]=1
    entries+=("$path")
    if ((manifest_version == 2)); then
      if [[ "$action" == created ]]; then
        [[ "$extra" == '-' ]] ||
          die "created entry $path must use '-' as its checksum"
      fi
    fi
    if [[ "$action" == modified ]]; then
      relative=${path#/}
      saved="$BACKUP_DIR/$relative"
      [[ -e "$saved" || -L "$saved" ]] || die "backup data is missing for $path"
      parent=$(dirname -- "$saved")
      parent_real=$(realpath -e -- "$parent") ||
        die "cannot resolve backup payload parent: $saved"
      [[ "$parent_real" == "$BACKUP_DIR" || "$parent_real" == "$BACKUP_DIR/"* ]] ||
        die "backup payload escapes the backup directory: $path"

      if [[ -L "$saved" ]]; then
        if ((manifest_version == 2)); then
          [[ "$extra" =~ ^link:[A-Za-z0-9+/]+=*$ ]] ||
            die "invalid symlink checksum for $path"
          checksum=$(printf '%s' "${extra#link:}" | base64 -d 2>/dev/null) ||
            die "invalid base64 checksum for $path"
          [[ -n "$checksum" ]] || die "empty symlink target in checksum for $path"
          [[ "$(readlink -- "$saved")" == "$checksum" ]] ||
            die "checksum mismatch for $path"
        fi
      elif [[ ! -f "$saved" ]]; then
        die "backup payload is not a regular file or symlink: $saved"
      else
        if ((manifest_version == 2)); then
          [[ "$extra" =~ ^[0-9a-f]{64}$ ]] || die "invalid checksum for $path"
          [[ "$(sha256sum -- "$saved" | awk '{print $1}')" == "$extra" ]] ||
            die "checksum mismatch for $path"
        fi
      fi
    fi
  done <"$entries_file"
  rm -f -- "$entries_file"

  ((${#entries[@]} > 0)) || warn 'MANIFEST is empty; only runtime state can be restored.'

  # Validate auxiliary snapshots when present.
  for state_file in \
    "$BACKUP_DIR/systemd-units.tsv" \
    "$BACKUP_DIR/sysctl-runtime.tsv" \
    "$BACKUP_DIR/networkmanager-profiles.tsv" \
    "$BACKUP_DIR/networkmanager-identity.tsv"; do
    [[ -e "$state_file" ]] || continue
    [[ ! -L "$state_file" ]] || die "state file must not be a symbolic link: $state_file"
    [[ -f "$state_file" ]] || die "state file is not a regular file: $state_file"
    [[ $(stat -c '%u' "$state_file") == 0 ]] || die "state file is not owned by root: $state_file"
    state_mode=$(stat -c '%a' "$state_file")
    (((8#$state_mode & 077) == 0)) || die "state file permissions are too broad: $state_file"
  done

  # Validate snapshot contents before restoring any managed file. Metadata
  # checks alone are not sufficient: malformed payloads must not abort midway.
  validate_auxiliary_snapshots

  log 'Restoring managed files:'
  while IFS=
    [[ -n "${path:-}" ]] || continue
    relative=${path#/}
    saved="$BACKUP_DIR/$relative"
    target="${ROOT_PREFIX}${path}"
    case "$action" in
      modified)
        parent=$(dirname -- "$target")
        run mkdir -p -m 0755 -- "$parent"
        if ((DRY_RUN == 0)); then
          temporary=$(mktemp "$parent/.moriarty-restore.XXXXXX") ||
            die "cannot stage restore for $path"
          register_temp "$temporary"
          cp -aT -- "$saved" "$temporary" || {
            rm -f -- "$temporary"
            die "cannot stage restore for $path"
          }
          sync -- "$temporary" 2>/dev/null || true
          mv -fT -- "$temporary" "$target" ||
            die "cannot install restored $path"
          sync -- "$parent" 2>/dev/null || true
        fi
        log "  restored $path"
        ;;
      created)
        run rm -f -- "$target"
        log "  removed  $path"
        ;;
    esac
  done < <(
    if ((manifest_version == 2)); then
      tail -n +2 "$MANIFEST" | tac
    else
      tac -- "$MANIFEST"
    fi
  )

  # Saved NetworkManager profile fields.
  restore_networkmanager_profiles || warn 'NetworkManager profile restoration was incomplete.'

  restore_networkmanager_identity || warn 'NetworkManager identity restoration was incomplete.'

  log 'Reloading system configuration and restoring runtime state:'
  run systemctl daemon-reload || warn 'systemd daemon-reload failed'
  if command -v sysctl >/dev/null 2>&1; then
    run sysctl --system || warn 'sysctl --system reported an error while loading restored files'
  fi
  if command -v nmcli >/dev/null 2>&1; then
    run nmcli general reload || warn 'NetworkManager reload failed'
  fi

  for unit in NetworkManager.service systemd-resolved.service dnscrypt-proxy.service avahi-daemon.service; do
    run systemctl try-restart "$unit" || true
  done
  restore_systemd_states || warn 'systemd service-state restoration was incomplete.'
  restore_sysctl_runtime || warn 'runtime sysctl restoration was incomplete.'

  log ''
  log 'Restore process finished.'
  log 'Review warnings above. Packages installed by Moriarty are intentionally not removed.'
  log 'Some kernel settings cannot be reversed during the same boot (for example kernel.kexec_load_disabled); reboot to clear them.'
}

main "$@"
\t' read -r action path extra ||
    [[ -n "${action:-}${path:-}${extra:-}" ]]; do
    [[ -n "${action:-}" ]] || continue
    [[ "$action" == modified || "$action" == created ]] || die "unknown MANIFEST action: $action"
    allowed_path "$path" || die "MANIFEST path is not allowed: $path"
    if [[ -n ${seen_paths["$path"]:-} ]]; then
      die "duplicate MANIFEST path: $path"
    fi
    seen_paths["$path"]=1
    entries+=("$path")
    if ((manifest_version == 2)); then
      if [[ "$action" == created ]]; then
        [[ "$extra" == '-' ]] ||
          die "created entry $path must use '-' as its checksum"
      fi
    fi
    if [[ "$action" == modified ]]; then
      relative=${path#/}
      saved="$BACKUP_DIR/$relative"
      [[ -e "$saved" || -L "$saved" ]] || die "backup data is missing for $path"
      parent=$(dirname -- "$saved")
      parent_real=$(realpath -e -- "$parent") ||
        die "cannot resolve backup payload parent: $saved"
      [[ "$parent_real" == "$BACKUP_DIR" || "$parent_real" == "$BACKUP_DIR/"* ]] ||
        die "backup payload escapes the backup directory: $path"

      if [[ -L "$saved" ]]; then
        if ((manifest_version == 2)); then
          [[ "$extra" =~ ^link:[A-Za-z0-9+/]+=*$ ]] ||
            die "invalid symlink checksum for $path"
          checksum=$(printf '%s' "${extra#link:}" | base64 -d 2>/dev/null) ||
            die "invalid base64 checksum for $path"
          [[ -n "$checksum" ]] || die "empty symlink target in checksum for $path"
          [[ "$(readlink -- "$saved")" == "$checksum" ]] ||
            die "checksum mismatch for $path"
        fi
      elif [[ ! -f "$saved" ]]; then
        die "backup payload is not a regular file or symlink: $saved"
      else
        if ((manifest_version == 2)); then
          [[ "$extra" =~ ^[0-9a-f]{64}$ ]] || die "invalid checksum for $path"
          [[ "$(sha256sum -- "$saved" | awk '{print $1}')" == "$extra" ]] ||
            die "checksum mismatch for $path"
        fi
      fi
    fi
  done <"$entries_file"
  rm -f -- "$entries_file"

  ((${#entries[@]} > 0)) || warn 'MANIFEST is empty; only runtime state can be restored.'

  # Validate auxiliary snapshots when present.
  for state_file in \
    "$BACKUP_DIR/systemd-units.tsv" \
    "$BACKUP_DIR/sysctl-runtime.tsv" \
    "$BACKUP_DIR/networkmanager-profiles.tsv" \
    "$BACKUP_DIR/networkmanager-identity.tsv"; do
    [[ -e "$state_file" ]] || continue
    [[ ! -L "$state_file" ]] || die "state file must not be a symbolic link: $state_file"
    [[ -f "$state_file" ]] || die "state file is not a regular file: $state_file"
    [[ $(stat -c '%u' "$state_file") == 0 ]] || die "state file is not owned by root: $state_file"
    state_mode=$(stat -c '%a' "$state_file")
    (((8#$state_mode & 077) == 0)) || die "state file permissions are too broad: $state_file"
  done

  # Validate snapshot contents before restoring any managed file. Metadata
  # checks alone are not sufficient: malformed payloads must not abort midway.
  validate_auxiliary_snapshots

  log 'Restoring managed files:'
  while IFS=
    [[ -n "${path:-}" ]] || continue
    relative=${path#/}
    saved="$BACKUP_DIR/$relative"
    target="${ROOT_PREFIX}${path}"
    case "$action" in
      modified)
        parent=$(dirname -- "$target")
        run mkdir -p -m 0755 -- "$parent"
        if ((DRY_RUN == 0)); then
          temporary=$(mktemp "$parent/.moriarty-restore.XXXXXX") ||
            die "cannot stage restore for $path"
          register_temp "$temporary"
          cp -aT -- "$saved" "$temporary" || {
            rm -f -- "$temporary"
            die "cannot stage restore for $path"
          }
          sync -- "$temporary" 2>/dev/null || true
          mv -fT -- "$temporary" "$target" ||
            die "cannot install restored $path"
          sync -- "$parent" 2>/dev/null || true
        fi
        log "  restored $path"
        ;;
      created)
        run rm -f -- "$target"
        log "  removed  $path"
        ;;
    esac
  done < <(
    if ((manifest_version == 2)); then
      tail -n +2 "$MANIFEST" | tac
    else
      tac -- "$MANIFEST"
    fi
  )

  # Saved NetworkManager profile fields.
  restore_networkmanager_profiles || warn 'NetworkManager profile restoration was incomplete.'

  restore_networkmanager_identity || warn 'NetworkManager identity restoration was incomplete.'

  log 'Reloading system configuration and restoring runtime state:'
  run systemctl daemon-reload || warn 'systemd daemon-reload failed'
  if command -v sysctl >/dev/null 2>&1; then
    run sysctl --system || warn 'sysctl --system reported an error while loading restored files'
  fi
  if command -v nmcli >/dev/null 2>&1; then
    run nmcli general reload || warn 'NetworkManager reload failed'
  fi

  for unit in NetworkManager.service systemd-resolved.service dnscrypt-proxy.service avahi-daemon.service; do
    run systemctl try-restart "$unit" || true
  done
  restore_systemd_states || warn 'systemd service-state restoration was incomplete.'
  restore_sysctl_runtime || warn 'runtime sysctl restoration was incomplete.'

  log ''
  log 'Restore process finished.'
  log 'Review warnings above. Packages installed by Moriarty are intentionally not removed.'
  log 'Some kernel settings cannot be reversed during the same boot (for example kernel.kexec_load_disabled); reboot to clear them.'
}

main "$@"
\t' read -r action path extra || [[ -n "\${action:-}\${path:-}\${extra:-}" ]]; do
    [[ -n "${path:-}" ]] || continue
    relative=${path#/}
    saved="$BACKUP_DIR/$relative"
    target="${ROOT_PREFIX}${path}"
    case "$action" in
      modified)
        parent=$(dirname -- "$target")
        run mkdir -p -m 0755 -- "$parent"
        if ((DRY_RUN == 0)); then
          temporary=$(mktemp "$parent/.moriarty-restore.XXXXXX") ||
            die "cannot stage restore for $path"
          register_temp "$temporary"
          cp -aT -- "$saved" "$temporary" || {
            rm -f -- "$temporary"
            die "cannot stage restore for $path"
          }
          sync -- "$temporary" 2>/dev/null || true
          mv -fT -- "$temporary" "$target" ||
            die "cannot install restored $path"
          sync -- "$parent" 2>/dev/null || true
        fi
        log "  restored $path"
        ;;
      created)
        run rm -f -- "$target"
        log "  removed  $path"
        ;;
    esac
  done < <(
    if ((manifest_version == 2)); then
      tail -n +2 "$MANIFEST" | tac
    else
      tac -- "$MANIFEST"
    fi
  )

  # Saved NetworkManager profile fields.
  restore_networkmanager_profiles || warn 'NetworkManager profile restoration was incomplete.'

  restore_networkmanager_identity || warn 'NetworkManager identity restoration was incomplete.'

  log 'Reloading system configuration and restoring runtime state:'
  run systemctl daemon-reload || warn 'systemd daemon-reload failed'
  if command -v sysctl >/dev/null 2>&1; then
    run sysctl --system || warn 'sysctl --system reported an error while loading restored files'
  fi
  if command -v nmcli >/dev/null 2>&1; then
    run nmcli general reload || warn 'NetworkManager reload failed'
  fi

  for unit in NetworkManager.service systemd-resolved.service dnscrypt-proxy.service avahi-daemon.service; do
    run systemctl try-restart "$unit" || true
  done
  restore_systemd_states || warn 'systemd service-state restoration was incomplete.'
  restore_sysctl_runtime || warn 'runtime sysctl restoration was incomplete.'

  log ''
  log 'Restore process finished.'
  log 'Review warnings above. Packages installed by Moriarty are intentionally not removed.'
  log 'Some kernel settings cannot be reversed during the same boot (for example kernel.kexec_load_disabled); reboot to clear them.'
}

main "$@"
\t' read -r action path extra ||
    [[ -n "${action:-}${path:-}${extra:-}" ]]; do
    [[ -n "${action:-}" ]] || continue
    [[ "$action" == modified || "$action" == created ]] || die "unknown MANIFEST action: $action"
    allowed_path "$path" || die "MANIFEST path is not allowed: $path"
    if [[ -n ${seen_paths["$path"]:-} ]]; then
      die "duplicate MANIFEST path: $path"
    fi
    seen_paths["$path"]=1
    entries+=("$path")
    if ((manifest_version == 2)); then
      if [[ "$action" == created ]]; then
        [[ "$extra" == '-' ]] ||
          die "created entry $path must use '-' as its checksum"
      fi
    fi
    if [[ "$action" == modified ]]; then
      relative=${path#/}
      saved="$BACKUP_DIR/$relative"
      [[ -e "$saved" || -L "$saved" ]] || die "backup data is missing for $path"
      parent=$(dirname -- "$saved")
      parent_real=$(realpath -e -- "$parent") ||
        die "cannot resolve backup payload parent: $saved"
      [[ "$parent_real" == "$BACKUP_DIR" || "$parent_real" == "$BACKUP_DIR/"* ]] ||
        die "backup payload escapes the backup directory: $path"

      if [[ -L "$saved" ]]; then
        if ((manifest_version == 2)); then
          [[ "$extra" =~ ^link:[A-Za-z0-9+/]+=*$ ]] ||
            die "invalid symlink checksum for $path"
          checksum=$(printf '%s' "${extra#link:}" | base64 -d 2>/dev/null) ||
            die "invalid base64 checksum for $path"
          [[ -n "$checksum" ]] || die "empty symlink target in checksum for $path"
          [[ "$(readlink -- "$saved")" == "$checksum" ]] ||
            die "checksum mismatch for $path"
        fi
      elif [[ ! -f "$saved" ]]; then
        die "backup payload is not a regular file or symlink: $saved"
      else
        if ((manifest_version == 2)); then
          [[ "$extra" =~ ^[0-9a-f]{64}$ ]] || die "invalid checksum for $path"
          [[ "$(sha256sum -- "$saved" | awk '{print $1}')" == "$extra" ]] ||
            die "checksum mismatch for $path"
        fi
      fi
    fi
  done <"$entries_file"
  rm -f -- "$entries_file"

  ((${#entries[@]} > 0)) || warn 'MANIFEST is empty; only runtime state can be restored.'

  # Validate auxiliary snapshots when present.
  for state_file in \
    "$BACKUP_DIR/systemd-units.tsv" \
    "$BACKUP_DIR/sysctl-runtime.tsv" \
    "$BACKUP_DIR/networkmanager-profiles.tsv" \
    "$BACKUP_DIR/networkmanager-identity.tsv"; do
    [[ -e "$state_file" ]] || continue
    [[ ! -L "$state_file" ]] || die "state file must not be a symbolic link: $state_file"
    [[ -f "$state_file" ]] || die "state file is not a regular file: $state_file"
    [[ $(stat -c '%u' "$state_file") == 0 ]] || die "state file is not owned by root: $state_file"
    state_mode=$(stat -c '%a' "$state_file")
    (((8#$state_mode & 077) == 0)) || die "state file permissions are too broad: $state_file"
  done

  # Validate snapshot contents before restoring any managed file. Metadata
  # checks alone are not sufficient: malformed payloads must not abort midway.
  validate_auxiliary_snapshots

  log 'Restoring managed files:'
  while IFS=
    [[ -n "${path:-}" ]] || continue
    relative=${path#/}
    saved="$BACKUP_DIR/$relative"
    target="${ROOT_PREFIX}${path}"
    case "$action" in
      modified)
        parent=$(dirname -- "$target")
        run mkdir -p -m 0755 -- "$parent"
        if ((DRY_RUN == 0)); then
          temporary=$(mktemp "$parent/.moriarty-restore.XXXXXX") ||
            die "cannot stage restore for $path"
          register_temp "$temporary"
          cp -aT -- "$saved" "$temporary" || {
            rm -f -- "$temporary"
            die "cannot stage restore for $path"
          }
          sync -- "$temporary" 2>/dev/null || true
          mv -fT -- "$temporary" "$target" ||
            die "cannot install restored $path"
          sync -- "$parent" 2>/dev/null || true
        fi
        log "  restored $path"
        ;;
      created)
        run rm -f -- "$target"
        log "  removed  $path"
        ;;
    esac
  done < <(
    if ((manifest_version == 2)); then
      tail -n +2 "$MANIFEST" | tac
    else
      tac -- "$MANIFEST"
    fi
  )

  # Saved NetworkManager profile fields.
  restore_networkmanager_profiles || warn 'NetworkManager profile restoration was incomplete.'

  restore_networkmanager_identity || warn 'NetworkManager identity restoration was incomplete.'

  log 'Reloading system configuration and restoring runtime state:'
  run systemctl daemon-reload || warn 'systemd daemon-reload failed'
  if command -v sysctl >/dev/null 2>&1; then
    run sysctl --system || warn 'sysctl --system reported an error while loading restored files'
  fi
  if command -v nmcli >/dev/null 2>&1; then
    run nmcli general reload || warn 'NetworkManager reload failed'
  fi

  for unit in NetworkManager.service systemd-resolved.service dnscrypt-proxy.service avahi-daemon.service; do
    run systemctl try-restart "$unit" || true
  done
  restore_systemd_states || warn 'systemd service-state restoration was incomplete.'
  restore_sysctl_runtime || warn 'runtime sysctl restoration was incomplete.'

  log ''
  log 'Restore process finished.'
  log 'Review warnings above. Packages installed by Moriarty are intentionally not removed.'
  log 'Some kernel settings cannot be reversed during the same boot (for example kernel.kexec_load_disabled); reboot to clear them.'
}

main "$@"
\t' read -r action path extra || [[ -n "\${action:-}\${path:-}\${extra:-}" ]]; do
    [[ -n "${path:-}" ]] || continue
    relative=${path#/}
    saved="$BACKUP_DIR/$relative"
    target="${ROOT_PREFIX}${path}"
    case "$action" in
      modified)
        parent=$(dirname -- "$target")
        run mkdir -p -m 0755 -- "$parent"
        if ((DRY_RUN == 0)); then
          temporary=$(mktemp "$parent/.moriarty-restore.XXXXXX") ||
            die "cannot stage restore for $path"
          register_temp "$temporary"
          cp -aT -- "$saved" "$temporary" || {
            rm -f -- "$temporary"
            die "cannot stage restore for $path"
          }
          sync -- "$temporary" 2>/dev/null || true
          mv -fT -- "$temporary" "$target" ||
            die "cannot install restored $path"
          sync -- "$parent" 2>/dev/null || true
        fi
        log "  restored $path"
        ;;
      created)
        run rm -f -- "$target"
        log "  removed  $path"
        ;;
    esac
  done < <(
    if ((manifest_version == 2)); then
      tail -n +2 "$MANIFEST" | tac
    else
      tac -- "$MANIFEST"
    fi
  )

  # Saved NetworkManager profile fields.
  restore_networkmanager_profiles || warn 'NetworkManager profile restoration was incomplete.'

  restore_networkmanager_identity || warn 'NetworkManager identity restoration was incomplete.'

  log 'Reloading system configuration and restoring runtime state:'
  run systemctl daemon-reload || warn 'systemd daemon-reload failed'
  if command -v sysctl >/dev/null 2>&1; then
    run sysctl --system || warn 'sysctl --system reported an error while loading restored files'
  fi
  if command -v nmcli >/dev/null 2>&1; then
    run nmcli general reload || warn 'NetworkManager reload failed'
  fi

  for unit in NetworkManager.service systemd-resolved.service dnscrypt-proxy.service avahi-daemon.service; do
    run systemctl try-restart "$unit" || true
  done
  restore_systemd_states || warn 'systemd service-state restoration was incomplete.'
  restore_sysctl_runtime || warn 'runtime sysctl restoration was incomplete.'

  log ''
  log 'Restore process finished.'
  log 'Review warnings above. Packages installed by Moriarty are intentionally not removed.'
  log 'Some kernel settings cannot be reversed during the same boot (for example kernel.kexec_load_disabled); reboot to clear them.'
}

main "$@"
\t' read -r action path extra || [[ -n "${action:-}${path:-}${extra:-}" ]]; do
    [[ -n "${path:-}" ]] || continue
    relative=${path#/}
    saved="$BACKUP_DIR/$relative"
    target="${ROOT_PREFIX}${path}"
    case "$action" in
      modified)
        parent=$(dirname -- "$target")
        run mkdir -p -m 0755 -- "$parent"
        if ((DRY_RUN == 0)); then
          temporary=$(mktemp "$parent/.moriarty-restore.XXXXXX") ||
            die "cannot stage restore for $path"
          register_temp "$temporary"
          cp -aT -- "$saved" "$temporary" || {
            rm -f -- "$temporary"
            die "cannot stage restore for $path"
          }
          sync -- "$temporary" 2>/dev/null || true
          mv -fT -- "$temporary" "$target" ||
            die "cannot install restored $path"
          sync -- "$parent" 2>/dev/null || true
        fi
        log "  restored $path"
        ;;
      created)
        run rm -f -- "$target"
        log "  removed  $path"
        ;;
    esac
  done < <(
    if ((manifest_version == 2)); then
      tail -n +2 "$MANIFEST" | tac
    else
      tac -- "$MANIFEST"
    fi
  )

  # Saved NetworkManager profile fields.
  restore_networkmanager_profiles || warn 'NetworkManager profile restoration was incomplete.'

  restore_networkmanager_identity || warn 'NetworkManager identity restoration was incomplete.'

  log 'Reloading system configuration and restoring runtime state:'
  run systemctl daemon-reload || warn 'systemd daemon-reload failed'
  if command -v sysctl >/dev/null 2>&1; then
    run sysctl --system || warn 'sysctl --system reported an error while loading restored files'
  fi
  if command -v nmcli >/dev/null 2>&1; then
    run nmcli general reload || warn 'NetworkManager reload failed'
  fi

  for unit in NetworkManager.service systemd-resolved.service dnscrypt-proxy.service avahi-daemon.service; do
    run systemctl try-restart "$unit" || true
  done
  restore_systemd_states || warn 'systemd service-state restoration was incomplete.'
  restore_sysctl_runtime || warn 'runtime sysctl restoration was incomplete.'

  log ''
  log 'Restore process finished.'
  log 'Review warnings above. Packages installed by Moriarty are intentionally not removed.'
  log 'Some kernel settings cannot be reversed during the same boot (for example kernel.kexec_load_disabled); reboot to clear them.'
}

main "$@"
\t' read -r action path extra || [[ -n "\${action:-}\${path:-}\${extra:-}" ]]; do
    [[ -n "${path:-}" ]] || continue
    relative=${path#/}
    saved="$BACKUP_DIR/$relative"
    target="${ROOT_PREFIX}${path}"
    case "$action" in
      modified)
        parent=$(dirname -- "$target")
        run mkdir -p -m 0755 -- "$parent"
        if ((DRY_RUN == 0)); then
          temporary=$(mktemp "$parent/.moriarty-restore.XXXXXX") ||
            die "cannot stage restore for $path"
          register_temp "$temporary"
          cp -aT -- "$saved" "$temporary" || {
            rm -f -- "$temporary"
            die "cannot stage restore for $path"
          }
          sync -- "$temporary" 2>/dev/null || true
          mv -fT -- "$temporary" "$target" ||
            die "cannot install restored $path"
          sync -- "$parent" 2>/dev/null || true
        fi
        log "  restored $path"
        ;;
      created)
        run rm -f -- "$target"
        log "  removed  $path"
        ;;
    esac
  done < <(
    if ((manifest_version == 2)); then
      tail -n +2 "$MANIFEST" | tac
    else
      tac -- "$MANIFEST"
    fi
  )

  # Saved NetworkManager profile fields.
  restore_networkmanager_profiles || warn 'NetworkManager profile restoration was incomplete.'

  restore_networkmanager_identity || warn 'NetworkManager identity restoration was incomplete.'

  log 'Reloading system configuration and restoring runtime state:'
  run systemctl daemon-reload || warn 'systemd daemon-reload failed'
  if command -v sysctl >/dev/null 2>&1; then
    run sysctl --system || warn 'sysctl --system reported an error while loading restored files'
  fi
  if command -v nmcli >/dev/null 2>&1; then
    run nmcli general reload || warn 'NetworkManager reload failed'
  fi

  for unit in NetworkManager.service systemd-resolved.service dnscrypt-proxy.service avahi-daemon.service; do
    run systemctl try-restart "$unit" || true
  done
  restore_systemd_states || warn 'systemd service-state restoration was incomplete.'
  restore_sysctl_runtime || warn 'runtime sysctl restoration was incomplete.'

  log ''
  log 'Restore process finished.'
  log 'Review warnings above. Packages installed by Moriarty are intentionally not removed.'
  log 'Some kernel settings cannot be reversed during the same boot (for example kernel.kexec_load_disabled); reboot to clear them.'
}

main "$@"
\t' read -r action path extra ||
    [[ -n "${action:-}${path:-}${extra:-}" ]]; do
    [[ -n "${action:-}" ]] || continue
    [[ "$action" == modified || "$action" == created ]] || die "unknown MANIFEST action: $action"
    allowed_path "$path" || die "MANIFEST path is not allowed: $path"
    if [[ -n ${seen_paths["$path"]:-} ]]; then
      die "duplicate MANIFEST path: $path"
    fi
    seen_paths["$path"]=1
    entries+=("$path")
    if ((manifest_version == 2)); then
      if [[ "$action" == created ]]; then
        [[ "$extra" == '-' ]] ||
          die "created entry $path must use '-' as its checksum"
      fi
    fi
    if [[ "$action" == modified ]]; then
      relative=${path#/}
      saved="$BACKUP_DIR/$relative"
      [[ -e "$saved" || -L "$saved" ]] || die "backup data is missing for $path"
      parent=$(dirname -- "$saved")
      parent_real=$(realpath -e -- "$parent") ||
        die "cannot resolve backup payload parent: $saved"
      [[ "$parent_real" == "$BACKUP_DIR" || "$parent_real" == "$BACKUP_DIR/"* ]] ||
        die "backup payload escapes the backup directory: $path"

      if [[ -L "$saved" ]]; then
        if ((manifest_version == 2)); then
          [[ "$extra" =~ ^link:[A-Za-z0-9+/]+=*$ ]] ||
            die "invalid symlink checksum for $path"
          checksum=$(printf '%s' "${extra#link:}" | base64 -d 2>/dev/null) ||
            die "invalid base64 checksum for $path"
          [[ -n "$checksum" ]] || die "empty symlink target in checksum for $path"
          [[ "$(readlink -- "$saved")" == "$checksum" ]] ||
            die "checksum mismatch for $path"
        fi
      elif [[ ! -f "$saved" ]]; then
        die "backup payload is not a regular file or symlink: $saved"
      else
        if ((manifest_version == 2)); then
          [[ "$extra" =~ ^[0-9a-f]{64}$ ]] || die "invalid checksum for $path"
          [[ "$(sha256sum -- "$saved" | awk '{print $1}')" == "$extra" ]] ||
            die "checksum mismatch for $path"
        fi
      fi
    fi
  done <"$entries_file"
  rm -f -- "$entries_file"

  ((${#entries[@]} > 0)) || warn 'MANIFEST is empty; only runtime state can be restored.'

  # Validate auxiliary snapshots when present.
  for state_file in \
    "$BACKUP_DIR/systemd-units.tsv" \
    "$BACKUP_DIR/sysctl-runtime.tsv" \
    "$BACKUP_DIR/networkmanager-profiles.tsv" \
    "$BACKUP_DIR/networkmanager-identity.tsv"; do
    [[ -e "$state_file" ]] || continue
    [[ ! -L "$state_file" ]] || die "state file must not be a symbolic link: $state_file"
    [[ -f "$state_file" ]] || die "state file is not a regular file: $state_file"
    [[ $(stat -c '%u' "$state_file") == 0 ]] || die "state file is not owned by root: $state_file"
    state_mode=$(stat -c '%a' "$state_file")
    (((8#$state_mode & 077) == 0)) || die "state file permissions are too broad: $state_file"
  done

  # Validate snapshot contents before restoring any managed file. Metadata
  # checks alone are not sufficient: malformed payloads must not abort midway.
  validate_auxiliary_snapshots

  log 'Restoring managed files:'
  while IFS=
    [[ -n "${path:-}" ]] || continue
    relative=${path#/}
    saved="$BACKUP_DIR/$relative"
    target="${ROOT_PREFIX}${path}"
    case "$action" in
      modified)
        parent=$(dirname -- "$target")
        run mkdir -p -m 0755 -- "$parent"
        if ((DRY_RUN == 0)); then
          temporary=$(mktemp "$parent/.moriarty-restore.XXXXXX") ||
            die "cannot stage restore for $path"
          register_temp "$temporary"
          cp -aT -- "$saved" "$temporary" || {
            rm -f -- "$temporary"
            die "cannot stage restore for $path"
          }
          sync -- "$temporary" 2>/dev/null || true
          mv -fT -- "$temporary" "$target" ||
            die "cannot install restored $path"
          sync -- "$parent" 2>/dev/null || true
        fi
        log "  restored $path"
        ;;
      created)
        run rm -f -- "$target"
        log "  removed  $path"
        ;;
    esac
  done < <(
    if ((manifest_version == 2)); then
      tail -n +2 "$MANIFEST" | tac
    else
      tac -- "$MANIFEST"
    fi
  )

  # Saved NetworkManager profile fields.
  restore_networkmanager_profiles || warn 'NetworkManager profile restoration was incomplete.'

  restore_networkmanager_identity || warn 'NetworkManager identity restoration was incomplete.'

  log 'Reloading system configuration and restoring runtime state:'
  run systemctl daemon-reload || warn 'systemd daemon-reload failed'
  if command -v sysctl >/dev/null 2>&1; then
    run sysctl --system || warn 'sysctl --system reported an error while loading restored files'
  fi
  if command -v nmcli >/dev/null 2>&1; then
    run nmcli general reload || warn 'NetworkManager reload failed'
  fi

  for unit in NetworkManager.service systemd-resolved.service dnscrypt-proxy.service avahi-daemon.service; do
    run systemctl try-restart "$unit" || true
  done
  restore_systemd_states || warn 'systemd service-state restoration was incomplete.'
  restore_sysctl_runtime || warn 'runtime sysctl restoration was incomplete.'

  log ''
  log 'Restore process finished.'
  log 'Review warnings above. Packages installed by Moriarty are intentionally not removed.'
  log 'Some kernel settings cannot be reversed during the same boot (for example kernel.kexec_load_disabled); reboot to clear them.'
}

main "$@"
\t' read -r action path extra || [[ -n "\${action:-}\${path:-}\${extra:-}" ]]; do
    [[ -n "${path:-}" ]] || continue
    relative=${path#/}
    saved="$BACKUP_DIR/$relative"
    target="${ROOT_PREFIX}${path}"
    case "$action" in
      modified)
        parent=$(dirname -- "$target")
        run mkdir -p -m 0755 -- "$parent"
        if ((DRY_RUN == 0)); then
          temporary=$(mktemp "$parent/.moriarty-restore.XXXXXX") ||
            die "cannot stage restore for $path"
          register_temp "$temporary"
          cp -aT -- "$saved" "$temporary" || {
            rm -f -- "$temporary"
            die "cannot stage restore for $path"
          }
          sync -- "$temporary" 2>/dev/null || true
          mv -fT -- "$temporary" "$target" ||
            die "cannot install restored $path"
          sync -- "$parent" 2>/dev/null || true
        fi
        log "  restored $path"
        ;;
      created)
        run rm -f -- "$target"
        log "  removed  $path"
        ;;
    esac
  done < <(
    if ((manifest_version == 2)); then
      tail -n +2 "$MANIFEST" | tac
    else
      tac -- "$MANIFEST"
    fi
  )

  # Saved NetworkManager profile fields.
  restore_networkmanager_profiles || warn 'NetworkManager profile restoration was incomplete.'

  restore_networkmanager_identity || warn 'NetworkManager identity restoration was incomplete.'

  log 'Reloading system configuration and restoring runtime state:'
  run systemctl daemon-reload || warn 'systemd daemon-reload failed'
  if command -v sysctl >/dev/null 2>&1; then
    run sysctl --system || warn 'sysctl --system reported an error while loading restored files'
  fi
  if command -v nmcli >/dev/null 2>&1; then
    run nmcli general reload || warn 'NetworkManager reload failed'
  fi

  for unit in NetworkManager.service systemd-resolved.service dnscrypt-proxy.service avahi-daemon.service; do
    run systemctl try-restart "$unit" || true
  done
  restore_systemd_states || warn 'systemd service-state restoration was incomplete.'
  restore_sysctl_runtime || warn 'runtime sysctl restoration was incomplete.'

  log ''
  log 'Restore process finished.'
  log 'Review warnings above. Packages installed by Moriarty are intentionally not removed.'
  log 'Some kernel settings cannot be reversed during the same boot (for example kernel.kexec_load_disabled); reboot to clear them.'
}

main "$@"
