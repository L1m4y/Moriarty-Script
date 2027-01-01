#!/usr/bin/env bash
# Read-only network exposure diagnostics. Never changes firewall or resolver state.

network_audit_scope() {
  local endpoint=$1 address
  case "$endpoint" in
    \[*\]:*)
      address=${endpoint#\[}
      address=${address%%\]:*}
      ;;
    *:*) address=${endpoint%:*} ;;
    *) address=$endpoint ;;
  esac

  case "$address" in
    '' | '*' | 0.0.0.0 | :: | '::%'*)
      printf 'wildcard'
      ;;
    127.* | localhost | ::1 | '::1%'*)
      printf 'loopback'
      ;;
    *)
      printf 'bound'
      ;;
  esac
}

network_audit_sockets() {
  local output line protocol state local_endpoint process scope
  local -a fields=()
  printf '\nListening TCP/UDP sockets (ss -H -lntup):\n'
  if ! command -v ss >/dev/null 2>&1; then
    printf '  [unavailable] iproute2 ss command is not installed\n'
    return 0
  fi
  if ! output=$(ss -H -lntup 2>&1); then
    printf '  [unavailable] ss failed: %s\n' "$output"
    return 0
  fi
  if [[ -z "${output//[[:space:]]/}" ]]; then
    printf '  [OK] no listening TCP/UDP sockets were reported\n'
    return 0
  fi

  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    fields=()
    # Moriarty sets IFS to newline/tab globally; ss rows are space-delimited.
    IFS=$' \t' read -r -a fields <<<"$line"

    # ss -H -lntup emits: Netid State Recv-Q Send-Q Local Peer [Process].
    # Reject shifted/partial rows instead of classifying a queue or peer as
    # the local endpoint. Keep the original row visible for manual inspection.
    if (("${#fields[@]}" < 6)) ||
      [[ ! "${fields[0]}" =~ ^(tcp|udp)$ ]] ||
      [[ ! "${fields[1]}" =~ ^(LISTEN|UNCONN|ESTAB|CLOSE|SYN-SENT|SYN-RECV|FIN-WAIT-1|FIN-WAIT-2|TIME-WAIT|CLOSE-WAIT|LAST-ACK|CLOSING|BOUND)$ ]] ||
      [[ ! "${fields[2]}" =~ ^[0-9]+$ ]] ||
      [[ ! "${fields[3]}" =~ ^[0-9]+$ ]] ||
      [[ -z "${fields[4]}" || -z "${fields[5]}" ]]; then
      printf '  [unparsed] %s\n' "$line"
      continue
    fi

    protocol=${fields[0]}
    state=${fields[1]}
    local_endpoint=${fields[4]}
    # ${fields[*]:6} joins with the first IFS character; the global IFS
    # would embed newlines between process tokens instead of spaces.
    local IFS=' '
    process=${fields[*]:6}
    scope=$(network_audit_scope "$local_endpoint")
    case "$scope" in
      wildcard) printf '  [WILDCARD] %s %s %s' "$protocol" "$state" "$local_endpoint" ;;
      loopback) printf '  [LOOPBACK] %s %s %s' "$protocol" "$state" "$local_endpoint" ;;
      *) printf '  [BOUND] %s %s %s' "$protocol" "$state" "$local_endpoint" ;;
    esac
    [[ -n "$process" ]] && printf ' %s' "$process"
    printf '\n'
  done <<<"$output"
  printf '  Note: a wildcard or non-loopback bind is not proof of Internet reachability; routing, NAT, upstream and firewall policy also matter.\n'
}
network_audit_firewalls() {
  local output policy rules chains policy_family
  printf '\nFirewall managers and rulesets (inspection only):\n'

  if command -v ufw >/dev/null 2>&1; then
    if output=$(ufw status verbose 2>&1); then
      printf '  UFW: %s\n' "$(awk -F: '/^Status:/ { gsub(/^[[:space:]]+/, "", $2); print $2; exit }' <<<"$output")"
      print_indented_excerpt "$output" 6
    else
      printf '  UFW: status query failed: %s\n' "$output"
    fi
  else
    printf '  UFW: command not installed\n'
  fi

  if command -v firewall-cmd >/dev/null 2>&1; then
    if output=$(firewall-cmd --state 2>&1); then
      printf '  firewalld: %s\n' "$output"
    else
      printf '  firewalld: inactive or unavailable (%s)\n' "$output"
    fi
  else
    printf '  firewalld: command not installed\n'
  fi

  if command -v nft >/dev/null 2>&1; then
    if output=$(nft list ruleset 2>&1); then
      chains=$(grep -Ec '^[[:space:]]*type .* hook (input|forward|output)' <<<"$output" || true)
      printf '  nftables: ruleset readable; base chains with input/forward/output hooks: %s\n' "${chains:-0}"
      print_indented_excerpt "$(grep -E '^[[:space:]]*table |^[[:space:]]*chain |^[[:space:]]*type .* hook |^[[:space:]]*policy ' <<<"$output" || true)" 12
    else
      printf '  nftables: ruleset query failed: %s\n' "$output"
    fi
  else
    printf '  nftables: nft command not installed\n'
  fi

  for policy_family in IPv4 IPv6; do
    if [[ "$policy_family" == IPv4 ]]; then
      command -v iptables-save >/dev/null 2>&1 || {
        printf '  iptables IPv4: iptables-save not installed\n'
        continue
      }
      if output=$(iptables-save 2>&1); then
        policy=$(awk '$1 == ":INPUT" { print $2; exit }' <<<"$output")
        rules=$(grep -c '^-A INPUT ' <<<"$output" || true)
        printf '  iptables IPv4: INPUT policy=%s; INPUT rules=%s\n' "${policy:-unknown}" "${rules:-0}"
      else
        printf '  iptables IPv4: query failed: %s\n' "$output"
      fi
    else
      command -v ip6tables-save >/dev/null 2>&1 || {
        printf '  iptables IPv6: ip6tables-save not installed\n'
        continue
      }
      if output=$(ip6tables-save 2>&1); then
        policy=$(awk '$1 == ":INPUT" { print $2; exit }' <<<"$output")
        rules=$(grep -c '^-A INPUT ' <<<"$output" || true)
        printf '  iptables IPv6: INPUT policy=%s; INPUT rules=%s\n' "${policy:-unknown}" "${rules:-0}"
      else
        printf '  iptables IPv6: query failed: %s\n' "$output"
      fi
    fi
  done
  printf '  Note: these managers may share the Netfilter backend; seeing more than one tool does not by itself prove independent firewalls.\n'
}

network_audit_dns() {
  local resolver_file output link nameservers
  resolver_file=$(hostpath /etc/resolv.conf)
  printf '\nSystem resolver path:\n'
  if [[ -L "$resolver_file" ]]; then
    link=$(readlink -- "$resolver_file" 2>/dev/null || true)
    printf '  /etc/resolv.conf is a symlink: %s\n' "$link"
  elif [[ -f "$resolver_file" ]]; then
    printf '  /etc/resolv.conf is a regular file\n'
  else
    printf '  [missing] /etc/resolv.conf is not present or readable in the selected root\n'
  fi

  if [[ -r "$resolver_file" ]]; then
    nameservers=$(awk '$1 == "nameserver" && NF >= 2 { print $2 }' "$resolver_file")
    if [[ -n "$nameservers" ]]; then
      while IFS= read -r line; do
        [[ -n "$line" ]] && printf '  nameserver: %s\n' "$line"
      done <<<"$nameservers"
    else
      printf '  [warning] no nameserver entries found\n'
    fi
  fi

  if command -v resolvectl >/dev/null 2>&1; then
    if output=$(resolvectl dns 2>&1); then
      printf '  systemd-resolved DNS view:\n'
      print_indented_excerpt "$output" 8
    else
      printf '  systemd-resolved DNS view unavailable: %s\n' "$output"
    fi
  else
    printf '  resolvectl: command not installed\n'
  fi
}

audit_network_exposure() {
  printf 'Moriarty network exposure audit (read-only)\n'
  network_audit_sockets
  network_audit_firewalls
  network_audit_dns
  printf '\nNo firewall rules, NetworkManager profiles or resolver settings were changed.\n'
}
