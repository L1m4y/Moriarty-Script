#!/usr/bin/env bash
# Shared restore allowlists for apply rollback and standalone restore.
# Keep policy changes here so the two entry points cannot drift apart.

restore_sysctl_key_allowed() {
  case "${1:-}" in
    kernel.kptr_restrict | kernel.dmesg_restrict | kernel.printk | kernel.sysrq | \
      kernel.yama.ptrace_scope | kernel.unprivileged_bpf_disabled | \
      kernel.io_uring_disabled | kernel.kexec_load_disabled | \
      kernel.perf_event_paranoid | kernel.oops_limit | kernel.panic | \
      vm.mmap_rnd_bits | vm.mmap_rnd_compat_bits | vm.unprivileged_userfaultfd | \
      net.core.bpf_jit_harden | net.core.default_qdisc | \
      dev.tty.ldisc_autoload | dev.tty.legacy_tiocsti | \
      fs.protected_fifos | fs.protected_regular | fs.protected_symlinks | \
      fs.protected_hardlinks | fs.suid_dumpable | \
      net.ipv4.conf.all.accept_redirects | net.ipv4.conf.default.accept_redirects | \
      net.ipv4.conf.all.secure_redirects | net.ipv4.conf.default.secure_redirects | \
      net.ipv4.conf.all.send_redirects | net.ipv4.conf.default.send_redirects | \
      net.ipv4.conf.all.accept_source_route | net.ipv4.conf.default.accept_source_route | \
      net.ipv4.conf.all.log_martians | net.ipv4.conf.default.log_martians | \
      net.ipv4.conf.all.rp_filter | net.ipv4.conf.default.rp_filter | \
      net.ipv4.conf.all.arp_filter | net.ipv4.conf.default.arp_filter | \
      net.ipv4.conf.all.arp_ignore | net.ipv4.conf.all.arp_announce | \
      net.ipv4.tcp_syncookies | net.ipv4.tcp_rfc1337 | net.ipv4.tcp_synack_retries | \
      net.ipv4.tcp_max_syn_backlog | net.ipv4.tcp_slow_start_after_idle | \
      net.ipv4.tcp_congestion_control | net.ipv6.conf.all.accept_redirects | \
      net.ipv6.conf.default.accept_redirects | net.ipv6.conf.all.accept_source_route | \
      net.ipv6.conf.default.accept_source_route | \
      net.ipv6.conf.all.use_tempaddr | net.ipv6.conf.default.use_tempaddr)
      return 0
      ;;
    *) return 1 ;;
  esac
}

restore_networkmanager_identity_field_allowed() {
  case "${1:-}" in
    connection.stable-id | ethernet.cloned-mac-address | wifi.cloned-mac-address | \
      ipv4.dhcp-client-id | ipv4.dhcp-send-hostname | ipv6.dhcp-send-hostname | \
      ipv6.dhcp-duid | ipv6.addr-gen-mode | ipv6.ip6-privacy)
      return 0
      ;;
    *) return 1 ;;
  esac
}

restore_systemd_unit_allowed() {
  case "${1:-}" in
    dnscrypt-proxy.service | dnscrypt-proxy.socket | NetworkManager.service | \
      systemd-resolved.service | avahi-daemon.service | chronyd.service | \
      systemd-timesyncd.service | ufw.service)
      return 0
      ;;
    *) return 1 ;;
  esac
}

allowed_path() {
  case "${1:-}" in
    /etc/sysctl.d/99-moriarty-hardening.conf | \
      /etc/sysctl.d/99-moriarty-performance.conf | \
      /etc/sysctl.d/99-hardening.conf | \
      /etc/sysctl.d/99-performance.conf | \
      /etc/modprobe.d/99-moriarty-blacklist.conf | \
      /etc/modprobe.d/blacklist-obscure.conf | \
      /etc/modules-load.d/99-moriarty-bbr.conf | \
      /etc/systemd/network/10-moriarty-random-mac.link | \
      /etc/systemd/network/11-moriarty-random-mac-wifi.link | \
      /etc/NetworkManager/conf.d/00-moriarty-identity.conf | \
      /etc/NetworkManager/conf.d/00-mac-ip-randomize.conf | \
      /etc/NetworkManager/conf.d/90-dns-none.conf | \
      /etc/dnscrypt-proxy/dnscrypt-proxy.toml | \
      /etc/resolv.conf | \
      /etc/systemd/resolved.conf.d/99-moriarty-dns.conf | \
      /etc/systemd/resolved.conf.d/moriarty-dns.conf | \
      /etc/avahi/avahi-daemon.conf | \
      /etc/ufw/sysctl.conf | \
      /etc/chrony.conf | /etc/default/ufw | /etc/ufw/ufw.conf | \
      /etc/ufw/user.rules | /etc/ufw/user6.rules | \
      /etc/ufw/before.rules | /etc/ufw/after.rules | \
      /etc/ufw/before6.rules | /etc/ufw/after6.rules)
      return 0
      ;;
    *) return 1 ;;
  esac
}
