# Compatibility notes

- Supported on Arch Linux only, because of `pacman`. Generic boot options and external sysctl drop-ins are accommodated where detected, but other Arch-based derivatives are not officially supported or tested.
- Requires `systemd`, `NetworkManager`, `nmcli`, `modprobe`, and a standard
  `/etc/os-release`.
- `vm.*`, `dev.tty.legacy_tiocsti`, `kernel.io_uring_disabled`, and BPF keys may
  be absent on some kernels. These are reported as `unsupported`, not fatal unless
  the key exists and cannot be applied in mandatory mode.
- `strict` blocks `squashfs`, so Live ISOs, squashfs overlays, and some install
  media may fail unless you use `balanced` or `--skip-modules`.
- Strict mode also sets `kexec_load_disabled=1`, which cannot be unset until reboot.
- `strict` sets `kernel.sysrq=0`, disabling all Magic SysRq emergency shortcuts
  (sync, remount-read-only, process termination). `balanced` leaves SysRq at the
  kernel value.
- `strict` sets `kernel.oops_limit=1` and `kernel.panic=30`. Without an explicit
  `panic_on_oops`, `oops_limit=1` turns the first kernel Oops into a panic, and
  `panic=30` reboots 30 seconds later. This favours automatic recovery on a
  server but loses crash diagnostics and unsaved work on a workstation.
- Network tuning is opt-in (`--performance`). The default never writes
  `99-moriarty-performance.conf` and removes a previous one.
- Link-local and LAN discovery: `systemd-resolved` LLMNR/mDNS and Avahi
  publishing are disabled. Printers, NAS devices and other `.local` services
  may stop being discoverable; add hosts manually or use `--skip-avahi`.
  `block_unqualified` and `block_undelegated` also affect short LAN names and
  undelegated internal zones.
- IPv6-only networks without NAT64 cannot reach IPv4 DNSCrypt upstreams or the
  IPv4 bootstrap resolvers (`ipv6_servers=false`). Use an IPv4-capable network
  or adjust the DNSCrypt configuration manually after reading
  [THREAT-MODEL.md](THREAT-MODEL.md).
- `arp_filter` is intentionally not set. The kernel documents it for multihoming
  or source-routing topologies; applying it globally can break bridges,
  containers and virtualized interfaces. `arp_ignore=1` and `arp_announce=2`
  change ARP behaviour and should be checked on bridges and multihomed hosts.
  In bridged QEMU/KVM or macvlan/macvtap setups where guests must reach the
  host itself (or a host-provided gateway) at an address configured on a
  different interface, the strict host-model ARP policy can prevent guests
  from resolving that address. Reproduce with guests attached before relying
  on it; per-interface values cannot relax the `conf/all` maximum the kernel
  applies, so adjust the generated sysctl file deliberately for that lab.
- `tcp_synack_retries` is left at the kernel default (`5`). Lowering it is not a
  privacy control and can break connections on lossy or high-latency links.
- `kernel.unprivileged_bpf_disabled` is set to `2`: unprivileged BPF stays
  blocked, but the value can be reverted at runtime. Value `1` cannot be
  re-enabled until reboot and is deliberately not used, so restore remains
  meaningful.
- `--force-profile-dns` may clear static DNS and is not recommended on managed
  networks with corporate or 802.1X resolvers.
- DNS bootstrapping uses plain DNS. User DNS queries use the configured encrypted
  servers.
- Cold-start clock skew: the resolver metadata check, dnscrypt-proxy's DoH
  certificate validation, the signed resolver-list freshness window and
  Chrony's NTS-KE certificate validation all depend on the wall clock. With
  an RTC that is badly wrong at first boot (for example a dead CMOS battery),
  the first apply or `--enable-chrony-nts` run can fail closed; set the
  correct date and time from the local console before running Moriarty.
  Local validation stays delegated to the upstream resolvers
  (`DNSSEC=no` in `systemd-resolved`), as documented in
  [THREAT-MODEL.md](THREAT-MODEL.md).
