#!/usr/bin/env bash
# Read-only CPU microcode and Arch Linux security advisory diagnostics.

security_audit_microcode() {
  local cpuinfo vendor model revision package package_info journal_output
  cpuinfo=$(hostpath /proc/cpuinfo)
  printf '\nCPU microcode:\n'
  if [[ ! -r "$cpuinfo" ]]; then
    printf '  [unavailable] cannot read %s\n' "$cpuinfo"
    return 0
  fi

  vendor=$(awk -F: '/^vendor_id[[:space:]]*:/ { gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2; exit }' "$cpuinfo")
  model=$(awk -F: '/^model name[[:space:]]*:/ { sub(/^[[:space:]]+/, "", $2); print $2; exit }' "$cpuinfo")
  revision=$(awk -F: '/^microcode[[:space:]]*:/ { gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2; exit }' "$cpuinfo")
  printf '  vendor: %s\n' "${vendor:-unknown}"
  [[ -z "$model" ]] || printf '  model: %s\n' "$model"
  [[ -z "$revision" ]] || printf '  running microcode revision: %s\n' "$revision"

  case "$vendor" in
    GenuineIntel) package=intel-ucode ;;
    AuthenticAMD) package=amd-ucode ;;
    *)
      printf '  [info] CPU vendor is not recognized; cannot select a vendor microcode package\n'
      package=''
      ;;
  esac

  if [[ -n "$package" ]]; then
    if ! command -v pacman >/dev/null 2>&1; then
      printf '  [unavailable] pacman is not installed; cannot inspect %s\n' "$package"
    elif package_info=$(pacman -Q "$package" 2>&1); then
      printf '  [installed] %s\n' "$package_info"
    else
      printf '  [missing] %s is not installed\n' "$package"
    fi
  fi
  printf '  Early initramfs loading is not inferred from package presence or the running revision; verify the actual boot image with the tool for your initramfs generator (for example lsinitcpio --early on mkinitcpio systems) and the bootloader entry or UKI.\n'
  printf '  early-load log evidence (current boot):\n'
  if ! command -v journalctl >/dev/null 2>&1; then
    printf '  [unavailable] journalctl is not installed\n'
  elif journal_output=$(journalctl -k -b --no-pager --grep='microcode:' 2>&1); then
    if grep -Fqi 'Updated early from' <<<"$journal_output"; then
      printf '  [reported] kernel log contains an early microcode update\n'
      print_indented_excerpt "$(grep -i 'microcode:' <<<"$journal_output")" 8
    elif grep -Fqi 'Current revision' <<<"$journal_output"; then
      printf '  [info] current microcode revision logged, but no explicit early update record; this does not prove early loading failed\n'
      print_indented_excerpt "$(grep -i 'microcode:' <<<"$journal_output")" 8
    else
      printf '  [unknown] no current-boot microcode messages were returned\n'
    fi
  else
    printf '  [unavailable] could not read current-boot kernel log: %s\n' "$journal_output"
  fi
}

security_audit_arch_advisories() {
  local output status
  printf '\nArch Security Team advisories (arch-audit):\n'
  if ! command -v arch-audit >/dev/null 2>&1; then
    printf '  [not installed] arch-audit is optional; no packages were installed.\n'
    return 0
  fi
  if ! command -v timeout >/dev/null 2>&1; then
    printf '  [unavailable] timeout is missing; refusing to run an unbounded advisory query\n'
    return 0
  fi

  if output=$(timeout --signal=TERM --kill-after=5s 30s arch-audit --color never 2>&1); then
    status=0
  else
    status=$?
  fi

  case "$status" in
    0) printf '  [completed] arch-audit exited with status 0\n' ;;
    124 | 137) printf '  [timeout] arch-audit did not complete within the 30-second limit\n' ;;
    *) printf '  [completed with status %s] review the tool output; Moriarty does not reinterpret its exit code\n' "$status" ;;
  esac
  if [[ -n "$output" ]]; then
    print_indented_excerpt "$output" 40
  else
    printf '  [empty output] the utility returned no advisory text\n'
  fi
  printf '  Data source and advisory interpretation are provided by Arch Security Team / arch-audit. This is not a full vulnerability scan.\n'
}

audit_security_posture() {
  printf 'Moriarty host security audit (read-only)\n'
  security_audit_microcode
  security_audit_arch_advisories
  printf '\nNo packages, initramfs images, services or bootloader entries were changed.\n'
}
