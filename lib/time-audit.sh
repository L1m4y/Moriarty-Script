#!/usr/bin/env bash
# Read-only time synchronisation and NTS verification.

audit_time_security() {
  local chronyd_state timesyncd_state tracking sources authdata
  local counts nts_sources established unauth_sources

  printf 'Moriarty time synchronisation audit (read-only)\n'
  if command -v systemctl >/dev/null 2>&1; then
    chronyd_state=$(systemctl is-active chronyd.service 2>/dev/null || true)
    timesyncd_state=$(systemctl is-active systemd-timesyncd.service 2>/dev/null || true)
    printf '  chronyd: %s\n' "${chronyd_state:-unknown}"
    printf '  systemd-timesyncd: %s\n' "${timesyncd_state:-unknown}"
    if [[ "$chronyd_state" == active && "$timesyncd_state" == active ]]; then
      printf '  [warning] both time synchronisation services report active\n'
    fi
  else
    chronyd_state=unknown
    printf '  [unavailable] systemctl is not installed\n'
  fi

  if ! command -v chronyc >/dev/null 2>&1; then
    printf '  [unavailable] chronyc is not installed; NTS authentication cannot be inspected\n'
  elif [[ "$chronyd_state" != active ]]; then
    printf '  [info] chronyd is not active; no live NTS source state is available\n'
  else
    if tracking=$(chronyc tracking 2>&1); then
      printf '\nChrony clock tracking:\n'
      print_indented_excerpt "$tracking" 12
    else
      printf '  [unavailable] chronyc tracking failed: %s\n' "$tracking"
    fi

    if sources=$(chronyc -N sources 2>&1); then
      printf '\nChrony time sources:\n'
      print_indented_excerpt "$sources" 16
    else
      printf '  [unavailable] chronyc sources failed: %s\n' "$sources"
    fi

    if authdata=$(chronyc -n authdata 2>&1); then
      counts=$(awk '
        NR > 2 && $2 == "NTS" {
          nts++
          if ($3 ~ /^[0-9]+$/ && $3 > 0 &&
              $4 ~ /^[0-9]+$/ && $4 > 0 &&
              $5 ~ /^[0-9]+$/ && $5 > 0) established++
        }
        NR > 2 && $2 == "-" { unauth++ }
        END { printf "%d %d %d\n", nts, established, unauth }
      ' <<<"$authdata")
      IFS=' ' read -r nts_sources established unauth_sources <<<"$counts"
      printf '\nNTP source authentication:\n'
      print_indented_excerpt "$authdata" 16
      if ((nts_sources > 0)); then
        printf '  [NTS] authenticated NTS sources: %s; successful NTS key establishments: %s\n' "$nts_sources" "$established"
      else
        printf '  [warning] no NTS-authenticated sources are visible in chronyc authdata\n'
      fi
      if ((unauth_sources > 0)); then
        printf '  [warning] %s unauthenticated source(s) are visible; check authselectmode require and the effective Chrony configuration\n' "$unauth_sources"
      fi
    else
      printf '  [unavailable] chronyc authdata failed: %s\n' "$authdata"
      printf '  Run this audit with root privileges to inspect NTS authentication data through Chrony local control socket.\n'
    fi
  fi

  if command -v timedatectl >/dev/null 2>&1; then
    local sync_state
    sync_state=$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)
    [[ -z "$sync_state" ]] || printf '\nSystem clock reports NTPSynchronized=%s\n' "$sync_state"
  fi
  printf '\nNTS authenticates time sources; it does not hide all NTP packet metadata or your network identity.\n'
}
