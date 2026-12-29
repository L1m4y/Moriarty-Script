#!/usr/bin/env bash
# Read-only inventory of host TCP/IP settings relevant to passive OS fingerprinting.

audit_fingerprint_surface() {
  local key value timezone browser path version
  local -a keys=(
    net.ipv4.ip_default_ttl
    net.ipv6.conf.default.hop_limit
    net.ipv4.tcp_timestamps
    net.ipv4.tcp_window_scaling
    net.ipv4.tcp_sack
    net.ipv4.tcp_ecn
    net.ipv4.tcp_fastopen
    net.ipv4.tcp_congestion_control
    net.core.default_qdisc
  )
  local -a browsers=(firefox chromium chromium-browser brave-browser google-chrome-stable tor-browser floorp)

  printf 'Moriarty host fingerprint-surface audit (read-only)\n'
  printf '  kernel: %s\n' "$(uname -r)"
  printf '\nTCP/IP settings that can contribute to passive OS fingerprinting:\n'
  if ! command -v sysctl >/dev/null 2>&1; then
    printf '  [unavailable] sysctl is not installed\n'
  else
    for key in "${keys[@]}"; do
      if value=$(sysctl -n "$key" 2>/dev/null); then
        printf '  %s=%s\n' "$key" "$value"
      else
        printf '  [unavailable] %s\n' "$key"
      fi
    done
  fi

  printf '\nHost locale and timezone inputs:\n'
  printf '  LANG=%s\n' "${LANG:-unset}"
  printf '  LC_ALL=%s\n' "${LC_ALL:-unset}"
  if command -v timedatectl >/dev/null 2>&1; then
    timezone=$(timedatectl show -p Timezone --value 2>/dev/null || true)
    printf '  timezone=%s\n' "${timezone:-unavailable}"
  else
    printf '  timezone=unavailable (timedatectl not installed)\n'
  fi

  printf '\nBrowser executables found in PATH (not browser-profile inspection):\n'
  local found=0
  for browser in "${browsers[@]}"; do
    if path=$(command -v "$browser" 2>/dev/null); then
      version=''
      if command -v timeout >/dev/null 2>&1; then
        version=$(timeout --kill-after=1s 5s "$path" --version 2>/dev/null | head -n 1 || true)
      else
        version=$("$path" --version 2>/dev/null | head -n 1 || true)
      fi
      printf '  %s: %s' "$browser" "$path"
      [[ -z "$version" ]] || printf ' (%s)' "$version"
      printf '\n'
      found=1
    fi
  done
  ((found)) || printf '  no supported browser executable found in PATH\n'

  printf '\nInterpretation and limits:\n'
  printf '  These kernel defaults can contribute to passive TCP/IP OS fingerprinting; they are not a complete packet signature or a uniqueness score.\n'
  printf '  Browser fingerprints expose separate signals such as canvas/WebGL, fonts, language, timezone, screen size, extensions and JavaScript APIs.\n'
  printf '  Moriarty does not rewrite TCP/IP values, randomise browser properties or inspect browser profiles.\n'
  printf '  Use https://coveryourtracks.eff.org/ from each browser to measure the browser-visible surface.\n'
  printf '  Do not randomise individual values blindly: inconsistent or uncommon settings can make a device easier to distinguish.\n'
}
