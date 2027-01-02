# Detailed usage

## Execute

```bash
sudo bash moriarty.sh
```

Applying changes requires `EUID == 0`. Read-only modes (`--dry-run`, `--check`,
`--check-resolvers` and the `--audit-*` diagnostics) run as a regular user,
although live commands they invoke may be limited by permissions. Non-interactive
use:

```bash
sudo bash moriarty.sh --yes --profile balanced
```

## What is changed

| Phase | File or service |
| --- | --- |
| dependencies | `dnscrypt-proxy bind` by default; `chrony` with `--enable-chrony-nts`; `ufw iptables nftables` with `--enable-firewall` |
| sysctl | `/etc/sysctl.d/99-moriarty-hardening.conf` |
| performance (opt-in) | `/etc/sysctl.d/99-moriarty-performance.conf` and `/etc/modules-load.d/99-moriarty-bbr.conf` only with `--performance bbr` or `balanced`; removed with the default `none` |
| modules | `/etc/modprobe.d/99-moriarty-blacklist.conf` |
| identity | `/etc/NetworkManager/conf.d/00-moriarty-identity.conf` |
| profile DNS | `90-dns-none.conf` plus per-profile `ipv4/ipv6.dns` and `ignore-auto-dns` |
| DNS | `/etc/dnscrypt-proxy/dnscrypt-proxy.toml`, `/etc/resolv.conf` |
| resolved | `/etc/systemd/resolved.conf.d/99-moriarty-dns.conf` |
| avahi | `disable-publishing=yes` in `/etc/avahi/avahi-daemon.conf` |
| UFW sysctl | `net/ipv4/conf/*/rp_filter` and `log_martians` in `/etc/ufw/sysctl.conf` |
| Chrony NTS (opt-in) | `/etc/chrony.conf`, `chronyd.service`; disables `systemd-timesyncd.service` |
| UFW firewall (opt-in) | `/etc/default/ufw`, `/etc/ufw/ufw.conf`, `user.rules`, `user6.rules`; `ufw.service` |

Legacy filenames from previous Moriarty releases are removed after being backed up.

## Audit mode

```bash
sudo bash moriarty.sh --check
```

`--check` does not modify the system. It audits:

- hardening sysctl values (and the performance profile when not `none`);
- managed file presence according to the selected `--skip-*` flags;
- NetworkManager identity defaults, effective `main.dns`, and IPv4/IPv6
  profile DNS;
- `dnscrypt-proxy.service`, `/etc/resolv.conf`, direct and system DNS queries,
  NSS resolution, and foreign upstreams reported by `resolvectl`;
- module policy rules, distinguishing missing modules from missing rules;
- Avahi `[publish] disable-publishing` and service state;
- UFW sysctl alignment; when `--enable-firewall` is explicitly selected, the apply path also configures and verifies the documented inbound UFW profile.

Exit code is `0` only when there are no errors. Mismatches, missing managed
files, inactive DNS and unblocked modules are errors. Skipped components,
unavailable kernel keys and `pending-reboot` values are warnings, not errors.
The full report is copied to `/tmp/moriarty-check-report.txt`.

For testing against a fixture tree, `MORIARTY_ROOT=/path` prefixes the files
read by `--check`; apply never uses it.

Resolver metadata is also re-validated by `--check`. Because dnscrypt-proxy
refreshes its resolver list in the background (explicit `server_names` are not
re-filtered by `require_*`), run the dedicated mode periodically, for example
with a daily timer:

```ini
# /etc/systemd/system/moriarty-resolver-check.service
[Unit]
Description=Moriarty pinned resolver metadata check
After=network-online.target dnscrypt-proxy.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/bash /ruta/a/moriarty.sh --check-resolvers --no-color
```

```ini
# /etc/systemd/system/moriarty-resolver-check.timer
[Unit]
Description=Daily Moriarty resolver metadata revalidation

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true
Unit=moriarty-resolver-check.service

[Install]
WantedBy=timers.target
```

A failure exits non-zero and is visible in the journal/`systemctl --failed`;
it does not silently switch resolvers. Review `server_names` in
`/etc/dnscrypt-proxy/dnscrypt-proxy.toml` and re-run Moriarty to recover.

## Read-only diagnostics

These commands are separate from `--check` and do not require root. They do
not write configuration, start/stop services, install packages or change rules.

```bash
bash moriarty.sh --audit-network
bash moriarty.sh --audit-security
bash moriarty.sh --audit-time
bash moriarty.sh --audit-fingerprint
```

- `--audit-network` lists TCP/UDP listening sockets using `ss`, classifies
  loopback, wildcard and specific-address binds, inspects UFW/firewalld,
  nftables and IPv4/IPv6 iptables state when their tools are available and
  permissions allow, and reports the configured resolver path plus
  `resolvectl dns`. Process attribution may be incomplete without root. A wildcard or
  non-loopback bind is not proof that a port is reachable from the Internet:
  routing, NAT, upstream filtering and firewall policy also determine reachability.
- `--audit-security` identifies the CPU vendor and current microcode revision,
  checks the corresponding `intel-ucode` or `amd-ucode` package with pacman,
  and runs `arch-audit` only when installed. The advisory query may access the
  Arch Security Team data source and is bounded to 30 seconds. Moriarty displays
  the utility's exit status/output without reinterpreting it as a vulnerability count.
- Package presence and the running revision do **not** prove that early
  microcode is included in the initramfs or loaded at the earliest boot stage.
  Verify the actual image and bootloader entry with the tool for your
  initramfs generator — for example `lsinitcpio --early /path/to/initramfs`
  on mkinitcpio systems, or the corresponding listing/inspection tooling
  for dracut images and UKIs. The report also inspects current-boot
  `journalctl` microcode messages: an explicit “Updated early from” line is
  positive evidence; its absence is inconclusive when no newer update was needed.
  A custom kernel/bootloader may need separate configuration.
- `--audit-time` reports active `chronyd`/`systemd-timesyncd`, Chrony tracking,
  sources and `authdata`; it counts a successful NTS-KE only when the NTS row
  has non-zero KeyID, AEAD type and key length. It is read-only and does not
  enable NTS or change the clock.
- `--audit-fingerprint` inventories selected TCP/IP sysctls, locale/timezone
  inputs and browser executables in `PATH`. It does not inspect browser profiles,
  run a browser fingerprint test, compute a uniqueness score or change values.
  Browser-visible signals such as canvas, WebGL, fonts and screen dimensions
  must be evaluated in the browser itself.
- The diagnostics are inventories, not enforcement. They do not guarantee DNS
  leak prevention or provide a complete browser/network fingerprint assessment.

For fixture testing, `MORIARTY_ROOT` also redirects the audit's
`/etc/resolv.conf` and `/proc/cpuinfo` reads. Live commands such as `ss`,
`nft`, `pacman` and `arch-audit` still inspect the running host; tests must
mock those commands.

## Optional authenticated time and firewall controls

Both controls are opt-in and are applied only when their explicit flag is
passed. They participate in the same backup, rollback and standalone restore
flow as the other managed settings.

### Chrony with NTS

```bash
sudo bash moriarty.sh --enable-chrony-nts
sudo bash moriarty.sh --audit-time
chronyc -N authdata
chronyc tracking
timedatectl status
```

Moriarty validates the candidate with `chronyd -p`, adds an NTS-only source
selection policy (`authselectmode require`). The subsequent check warns until
at least one source reports a successful NTS-KE exchange. It disables
`systemd-timesyncd` while Chrony is enabled. The audit distinguishes NTS
sources from unauthenticated ones and checks KeyID, AEAD type and key length.

NTS authenticates time synchronization; it does not hide all NTP metadata.
A badly incorrect RTC can prevent the initial TLS certificate validation
needed by NTS. Correct the clock once if necessary. Permit outbound TCP 4460
for NTS-KE and UDP 123 for NTP. Do not run another time daemon alongside
Chrony.

### UFW host firewall

```bash
sudo bash moriarty.sh --enable-firewall
sudo ufw status verbose
bash moriarty.sh --audit-network
```

For a new UFW setup Moriarty applies deny incoming, allow outgoing and deny
routed defaults, enables IPv6, and enables the UFW service. It refuses to
replace a non-empty nftables/iptables ruleset or a competing firewall manager.
If an SSH server is detected, it requires the current `SSH_CONNECTION` so it
can create a source-and-port-scoped exception; preserve that variable through
`sudo` when applying remotely. An already-active UFW installation is left
unchanged rather than rewritten; checks report that it is pre-existing and do
not claim that its user-managed policy matches Moriarty's profile.

**This is an inbound host firewall, not DNS leak protection.** Outbound traffic
is allowed, including direct UDP/TCP 53, TCP 853 and HTTPS-based DoH. It does
not provide an egress allow-list, VPN kill switch, Docker policy integration or
protection from DNS clients that bypass the system resolver. Do not describe
it as a DNS anti-leak feature.

The firewall component backs up the UFW files it manages and records service
state so restore can return a previously inactive UFW installation to its
original state. Packages installed by Moriarty remain installed after restore.
A live apply/restore test is still required on real hardware; CI mocks system
tools and cannot prove that a host's actual ruleset is safe.

## Post-run checks

```bash
sysctl -n kernel.kptr_restrict kernel.dmesg_restrict kernel.sysrq \
  net.ipv4.conf.all.rp_filter net.ipv6.conf.all.use_tempaddr
systemctl is-active dnscrypt-proxy
dig example.com @127.0.0.1 +short
dig example.com +short
getent hosts example.com
resolvectl status
ip link # MAC changes after reboot
```

## DNS path

```text
libc/NSS -> /etc/resolv.conf -> 127.0.0.1:53 (dnscrypt-proxy)
systemd-resolved stub (127.0.0.53) -> 127.0.0.1:53 (proxy)
```

`/etc/resolv.conf` deliberately points directly at dnscrypt-proxy. The resolved
drop-in exists for programs and services that use `resolve` in `nsswitch.conf`.

## Partial changes

Use component flags when required by the deployment:

- `--skip-modules`: leaves the modprobe policy untouched.
- `--skip-network`: leaves NetworkManager completely untouched. If DNS is
  active, Moriarty requires `main.dns=none` to be effective in
  `NetworkManager --print-config` and stops before changing `/etc/resolv.conf`
  when it is not. Use `--skip-identity` instead if you only want to preserve
  MAC/DHCP/IPv6 identity while letting Moriarty install the DNS drop-in.
- `--skip-identity`: skips the NetworkManager identity defaults and per-profile
  identity fields (MAC, DHCP client-id, DHCPv6 DUID, IPv6 privacy) but still
  applies the DNS drop-in and per-profile DNS policy unless `--skip-dns` is
  also given.
- `--skip-dns`: does not install `dnscrypt-proxy`/`bind`, does not write the
  `90-dns-none.conf` drop-in, and does not touch per-profile DNS or
  `/etc/resolv.conf`. If a previous run installed these files, they stay in
  place and the script warns about it.
- `--skip-avahi`: leaves Avahi publishing untouched.
- `--skip-ufw`: leaves the UFW sysctl file untouched.

Contradictory combinations (`--skip-network` with `--force-profile-dns` or
`--force-profile-identity`, `--skip-identity` with `--force-profile-identity`,
`--skip-dns` with `--force-profile-dns`) are rejected before any change.

## Performance profile

Network tuning is not part of the security policy and is disabled by default.
Without `--performance`, Moriarty leaves qdisc, congestion control and TCP
tuning untouched, and removes `/etc/sysctl.d/99-moriarty-performance.conf` and
`/etc/modules-load.d/99-moriarty-bbr.conf` left by earlier versions (both are
backed up and restorable).

- `--performance bbr`: sets `net.core.default_qdisc=fq` and
  `net.ipv4.tcp_congestion_control=bbr` when BBR is available. If BBR cannot be
  loaded, no performance settings are written.
- `--performance balanced`: the same, plus `net.ipv4.tcp_max_syn_backlog=8192`
  and `net.ipv4.tcp_slow_start_after_idle=0`.

BBR and `fq` are not universally better than `fq_codel`, `cake` or a user-managed
queue discipline. Test on your network before enabling them.

## Restore

```bash
ls -lt /root | grep moriarty-backup || true
sudo ./moriarty-restore.sh --list
sudo ./moriarty-restore.sh --yes /root/moriarty-backup.20260...
```

Use `--dry-run` with restore to inspect a manifest before changing anything.
Restored service states come from `systemd-units.tsv`.

Restore cannot undo every kernel value in the same boot. In particular,
`kernel.kexec_load_disabled=1` (strict profile) stays set until the next reboot,
and modules loaded by Moriarty remain loaded. The full table is in
[THREAT-MODEL.md](THREAT-MODEL.md#reversibility).

## Uninstalling manually

Moriarty leaves installed packages installed. To remove optional packages after
restore:

```bash
sudo pacman -R dnscrypt-proxy bind
```

Only do this after restoring the DNS configuration or confirming another
resolver is active.
