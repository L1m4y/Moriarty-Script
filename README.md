<br/>

<div align="center">

<img src="assets/Moriarty-Icon.png" alt="Moriarty" width="192"/>

<h1>Moriarty</h1>

**One-shot PRIVACY hardening for Arch Linux.**

A single-command configuration profile for per-boot network identity, encrypted DNS and kernel hardening, with optional authenticated time synchronization and an inbound firewall.

[![OS](https://img.shields.io/badge/OS-Arch_Linux-D42F3F?logo=archlinux&logoColor=E7E7DB)](https://archlinux.org)
[![Shell](https://img.shields.io/badge/Shell-Bash-FF9700?logo=gnubash&logoColor=FFFFFF)](https://www.gnu.org/software/bash/)
[![ShellCheck](https://img.shields.io/github/actions/workflow/status/L1m4y/Moriarty-Script/shellcheck.yml?color=D42F3F&label=ShellCheck&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIyNCIgaGVpZ2h0PSIyNCIgdmlld0JveD0iMCAwIDUxMiA1MTIiPjxwYXRoIGZpbGw9IiNGRkZGRkYiIGQ9Ik00NzEuODM3IDI0OS41M2MzLjUzNyA4LjEtMy42OSAxNC4yOTQtOC42OTQgNC41NjZjLTQwLjUyMi03NC4xMzItNjEuMjU2LTU2LjIwOC0xMjEuMzEtNTIuMDYzbDUuNTktMTEuOTg2YzQ5LjQ0MS0yLjA5IDc5Ljg4LTI1LjA2NSAxMjQuNDE0IDU5LjQ4M20zMi45Ny0zMi45MjVjLTUuNTc5LTE1LjMyOC0yOS45OTQtMjYuNzEtNDMuNzI5LTM1LjQ1NWMtMTguMzQtMzQuNjIzLTg4LjU3Ny03NC42NjMtMTE5LjUzLTYzLjc4OGExMzEgMTMxIDAgMCAxIDQuMjggMjYuODgzYzUyLjY5LTEwLjQ4NiA4Ny4yMSA3LjU5MiAxMjYuODM0IDYxLjY4MWMyLjQ5OCAzLjQ0OC0uMDY0IDEwLjQ5NC0yLjI2NCA3LjAzOWMtMzIuNTY4LTQ3LjA5MS03MC4zOC03NS40NS0xMjQuMzk4LTU4LjcxMmMtLjM3NiAxOS4yNC04LjY3MSAzNy4zNi0xNi42NDQgNTMuODM0YzYuMTQ0IDM0LjMzOC0yLjYzNiA3OS44MjQtMTcuMzA0IDEyOC43OTVjNjAuNDc0LTUwLjU3NSAxNTcuNDM2LTQyLjQxNSAxOTEuNjggMzIuOTM2YzguNzg4LTQ4LjA5NCAxMi42MTItMTI1LjA2MyAxLjA3NS0xNTMuMjEzbS0zNy40MjIgOTguNjY4Yy0zMy41ODctMzguMTUyLTg4LjEzNC0zMy41OC0xMjIuMzE0LTI4LjIwM2MtNi44NjUuODQxLTIuNzU1LTguMTk0IDQuMTE2LTExLjc2YzIyLjYyOC01LjE5NyA3MS41OTUtMTMuOTMzIDExOC44MDQgMjguNzM5YzYuMjI2IDEwLjc2MiAyLjkwNSAxMS4wOTctLjYwNiAxMS4yMjRtMTMuNjEyLTE1LjgzMWMtMjIuMTA4LTM3LjUzNC03Ny4wMzktNDkuMTY3LTEzMS42MTYtNDAuMDE1Yy0yLjQ4LTEuNjc1LTMuNjM4LTQuMTUgMi4xOC0xMC44NDhjNjIuMzU3LTguODgzIDEwNi4yNzItLjg5MyAxMzEuMiAzOS42OWMzLjgxOCAxMC43NDggMi42NCAxMy41MzMtMS43NjQgMTEuMTczbTE2LjgzOCA4OS42N2MtMzQuMjk1LTEwNS41MjQtMTU2LjI4OS04Mi4xNi0xOTEuMjItMjkuOTg2Yy03LjU4MyAxMS41OS0xMC44OTMgMjEuNTctMTAuNTczIDMwLjE4bDYuMTU0IDQzLjI0YzEwLjAxNSAyMy4wOCA2My4yNDIgNTEuMjkyIDg4LjQ4NyA1MS41MDZjODQuMDA0LTkuMDAxIDExMi42My01NC43NSAxMDcuMTUyLTk0Ljk0bS0yMTAuNTM3LTE0LjkwNmMxNi40ODEtNDkuMzYzIDI5LjA2MS0xMDQuODMyIDI3LjA1LTE0MS45MDRjLTE0Ljk0MyAyMy4yNi00MC41MjYgNDMuMjI1LTY4LjE4IDUxLjcxOGM4LjQ5OCA3Ljc5NSAxOS41MzggMTQuNzc3IDMzLjQ0NiAyMS4xNTRjNS45OTYgMy4yNDMgMS41MzIgMTEuNDUzLTQuMDkzIDguOTI2Yy0xNy4yNy03LjkxOS0zMC41MzgtMTYuODMyLTQwLjMzLTI3LjA5NGMtMTQuMjM5IDIuOTQyLTUxLjM2MyAxLjA0Ni02Ni4yMzEtMS4yN2MtMTcuNDY5IDI0LjQ0OS0xOS45OTMgMzQuMTA0LTM4LjczMyA1OS41OTZsLTE2LjcwMyAyOC40MzdjNi4yMiAyMCAxMS44NSAzNC42MzcgMjEuNTUzIDQ3LjU5YzE2LjI0OCAyMC41MSA3MC41NSA1Mi4yOCA4NS4yNjggNTIuMjhjMTkuOTAzLS4yMDMgNTAuMDkyLTYxLjc5MyA2Ni45NTMtOTkuNDMzbS02NS42ODkgMzguNzIxYy0yMy4zMTgtMTguMDc4LTY0LjI3Mi0zMi4zOS01Ni4yMTEtNTcuOTEyYzEuOTAzLTYuMTQ1IDEwLjk3OS0zLjg5NyA5LjQ3NiAyLjU3NmMtNS4yOTggMTYuNDc5IDI2LjM1OCAyNy45MzYgNTIuMzU2IDQ3LjI4NWM1LjE5NyA0LjAzLS4xOTIgMTEuNTktNS42MjEgOC4wNTFtMjIuNjEtNDUuNzIzbC00My42MDgtMzUuODQ5Yy00Ljk0NS00LjU1MyAxLjMxLTExLjU1MyA2LjIzNi03LjU4NWw0My42MDcgMzUuODQ5YzQuNzUzIDQuMjY4LS43MzUgMTEuNTQ4LTYuMjM2IDcuNTg1TTE0Ljk4OCAxMzMuMjQ3YzkuOS0yLjk2OSAxMy42NzMtMTcuOTggMTUuODctMzQuODM1bC0xOC42NzctMS4wMDVjLTEyLjI4LS4xMS03LjQxMiAyMi4wMiAyLjgwNiAzNS44NG0yMiAzNS4wOTZjMjAuMzI5LTMxLjc3NyAyNS42ODUtNTQuNzM0IDE1LjkyNC02OC4zMjdsLTEyLjIzNS0uOTQxYy0yLjI5OSAxOC4xOTItNi40NjIgMzYuNjMzLTIwLjIwNiA0Mi42MjhhNjk3IDY5NyAwIDAgMSAxNi41MTcgMjYuNjRtMTUuNzUzIDY5LjQ5OGMyLjg5MyAxNi42NjMgOC40MjUgMzMuNDQ4IDE2LjIxNCA1MC40ODRsMjQuODcyLTQyLjM0MmMtMTMuNjg0IDguOTMxLTI3LjY1IDUuNjY5LTQxLjA4Ni04LjE0Mm0tMy43MDUtMTcuMDUxYzcuNTQ1IDExLjMxNyAxOS4yOSAyMy43MDkgMzIuMzg2IDE4LjQ2MWM0LjU3NS0xLjgzMiA4LjkzNS01LjUxOCAxMi45MTUtMTAuNzNjLTI2LjYxOC0zNi40MjktMzIuNjA1LTgzLjIwNS0xNS40ODEtMTI2LjEwN2wtMTQuMTYzLTEuMzdjNy41NjUgMTcuOTc4LjA5IDQzLjQ3Ny0yMi42NDkgNzcuNTE5Yy4yMTQgMTEuMzE3IDEuNTg4IDMzLjE5IDYuOTkyIDQyLjIyN205Ni43OC0xNzYuMjAxYy03MC4yNDUgNDEuMTc3LTc5LjQ3NCAxMzYuNDctMjcuNzEzIDE5MS44OUwwIDQzNy41NGw0Mi4zMzYgMjQuODY4bDExNS45NTktMTk3LjQxYzc4LjQ4MiAzNC44NjIgMTcwLjA3Mi0yMy4zODggMTcwLjA3Mi0xMTMuNDAxYzAtOTQuODMzLTEwMS42Ni0xNTQuNDI1LTE4Mi41NS0xMDcuMDA4bTkuODQzIDE5Ni45OWMtNjcuODI2LTM5Ljg3Mi02Ny44MjYtMTQwLjA5MyAwLTE3OS45NjVzMTUzLjA2NyAxMC4yMzggMTUzLjA2NyA4OS45ODNzLTg1LjI0MiAxMjkuODU1LTE1My4wNjcgODkuOTgyIi8%2BPC9zdmc%2B)](https://github.com/L1m4y/Moriarty-Script/actions/workflows/shellcheck.yml)
[![CI](https://img.shields.io/github/actions/workflow/status/L1m4y/Moriarty-Script/ci.yml?color=FF9700&label=CI&logo=githubactions&logoColor=FFFFFF)](https://github.com/L1m4y/Moriarty-Script/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-GPLv3-D42F3F?logo=open-source-initiative&logoColor=FFFFFF)](LICENSE)

</div>

## What it does

`moriarty.sh` runs 9 sequential phases (the Chrony and firewall phases are opt-in):

| # | Phase | Description |
|:-:|-------|-------------|
| 1 | **Dependencies** | Installs `dnscrypt-proxy` and `bind` (for `dig`) by default; `chrony` is installed only with `--enable-chrony-nts`, and `ufw`/`iptables`/`nftables` only with `--enable-firewall` |
| 2 | **Sysctl hardening** | 39 kernel/network tunables in `balanced` (44 in `strict`): hides kernel pointers and dmesg, ASLR, BPF and io_uring limits, redirect/source-route/martian controls, `rp_filter=2`, `protected_*`, `arp_ignore`/`arp_announce`, core dumps and IPv6 privacy. `arp_filter`, `tcp_synack_retries` and (in `balanced`) `kernel.sysrq=0` are not set. Performance tuning is opt-in via `--performance` and lives in a separate file |
| 3 | **Module blacklist** | Disables 25 obscure protocols and filesystems (`dccp`, `sctp`, `x25`, `atm`, `hfs`, `cramfs`...) through `install ... /bin/false`; `strict` adds `squashfs` and `udf` (27 total). Built-in modules and manual `insmod` are not covered; blocking `squashfs` in `strict` means Live ISO / install media will not mount unless the module is available |
| 4 | **Identity per boot** | NetworkManager derives MAC, DHCP client-id, DHCPv6 DUID and IPv6 interface-ID from one per-boot `stable-id`: identity is stable while a boot lasts and rotates after every reboot. No hostname is sent over DHCP and IPv6 privacy extensions are enabled |
| 5 | **Encrypted DNS** | `dnscrypt-proxy` on `127.0.0.1:53`, DNSSEC- and no-log-required, DNS-filtering disabled. NetworkManager's DNS integration is disabled so system-managed lookups use the proxy; applications with their own DoH or direct DNS can still bypass it |
| 6 | **resolved / Avahi / UFW sysctl** | `systemd-resolved` is configured to use dnscrypt for NSS/managed programs, while `/etc/resolv.conf` points directly at the proxy; LLMNR and `systemd-resolved` mDNS are disabled; Avahi publishing is silenced; UFW sysctl alignment is separate from the optional firewall profile |
| 7 | **Chrony NTS (optional)** | With `--enable-chrony-nts`, configures Chrony to require authenticated NTS sources and disables `systemd-timesyncd` while Chrony owns time synchronization |
| 8 | **UFW firewall (optional)** | With `--enable-firewall`, applies a basic inbound profile (deny incoming, allow outgoing, deny routed), enables IPv6 and protects detected SSH sessions; existing active UFW policy is left unchanged |
| 9 | **Verification** | Verifies the selected sysctl, DNS, NTS and firewall configuration; optional controls are checked only when enabled |

<details>
<summary><b>Representative sysctl parameters</b></summary>

```text
kernel.kptr_restrict = 2          kernel.dmesg_restrict = 1
kernel.unprivileged_bpf_disabled = 2
kernel.io_uring_disabled = 1      fs.suid_dumpable = 0
fs.protected_fifos = 2           fs.protected_regular = 2
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.all.arp_ignore = 1   net.ipv4.conf.all.arp_announce = 2
net.ipv6.conf.all.use_tempaddr = 2
```

`strict` adds `kernel.kexec_load_disabled = 1`, `kernel.perf_event_paranoid = 3`,
`kernel.sysrq = 0`, `kernel.oops_limit = 1` and `kernel.panic = 30`. The last two
turn a kernel Oops into a reboot after 30 seconds; see
[`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md).

Full list in `moriarty.sh`.

</details>

<details>
<summary><b>DNS resolvers used</b></summary>

| Resolver | Operator | Notes |
|----------|----------|-------|
| `quad9-dnscrypt-ip4-nofilter-pri` | Quad9 | DNSSEC, no filtering, no-logging |
| `dns.digitale-gesellschaft.ch` | Digital Society (CH) | DNSSEC, no-logging |
| bootstrap: `9.9.9.9`, `149.112.112.112` | Quad9 | plaintext, only to fetch the resolver list |

Requires DNSSEC and no logging; servers failing either check are rejected. `require_nolog`/`require_dnssec` reflect the operators' declared properties, not cryptographic proof, and `systemd-resolved` does not re-validate DNSSEC locally (`DNSSEC=no` in its drop-in): validation is trusted to the chosen upstream. Bootstrap queries are sent in clear text to fetch the signed resolver list and locate DoH endpoints, and may recur when the list refreshes. The list is fetched from GitHub, dnscrypt.info and jsDelivr mirrors; the Minisign signature (Minisign 2 key on dnscrypt-proxy ≥ 2.1.22, classic key before) is the authenticity check, not the mirror.

</details>

## Usage

```bash
git clone https://github.com/L1m4y/Moriarty-Script.git
cd Moriarty-Script
sudo bash moriarty.sh            # apply
sudo bash moriarty.sh --dry-run # show what would change first
bash moriarty.sh --audit-network # inspect listeners, firewall and DNS routing
bash moriarty.sh --audit-security # inspect microcode and Arch advisories
bash moriarty.sh --audit-time # inspect clock synchronisation and NTS state
bash moriarty.sh --audit-fingerprint # inspect host TCP/IP fingerprint inputs
sudo bash moriarty.sh --enable-chrony-nts # opt in to authenticated NTS time
sudo bash moriarty.sh --enable-firewall # opt in to the UFW host firewall
```

Restore the files changed by an apply:

```bash
sudo ./moriarty-restore.sh /root/moriarty-backup.<timestamp>
```

> [!IMPORTANT]
> **Reboot after running** so the new identity (MAC, DHCP client-id) takes effect.

### Requirements

- Arch Linux (`pacman`, `systemd`, `NetworkManager`). Generic boot options and external sysctl drop-ins are accommodated where detected, but other Arch-based derivatives are not officially supported or tested; see [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md).
- Root privileges (`sudo`)
- When DNS is enabled, Moriarty refuses active competing network managers (`systemd-networkd`, `dhcpcd` (including instances), `ConnMan`, `netctl`) and iwd's built-in network configuration. iwd remains compatible as a NetworkManager Wi-Fi backend when `EnableNetworkConfiguration` is disabled.
- Keep `lib/common.sh`, `lib/restore-policy.sh`, `lib/network-audit.sh`,
  `lib/security-audit.sh`, `lib/time-audit.sh`, `lib/fingerprint-audit.sh` and
  `lib/network-controls.sh` alongside both scripts; they provide shared restore
  operations, the managed-path policy, audit modules and optional controls.

`--enable-chrony-nts` is opt-in: it configures Chrony to require authenticated
NTS sources and disables `systemd-timesyncd` while Chrony owns time sync.
`--enable-firewall` is also opt-in: it installs UFW plus the iptables/nftables
tools and applies deny-incoming, allow-outgoing and deny-routed defaults with
IPv6 enabled. Existing active UFW policy is left untouched. The firewall is
**not** a DNS kill switch: outbound DNS and browser DoH remain possible, so this
option does not prevent DNS bypass or leaks. Neither option promises anonymity.

When enabling the firewall over SSH, run the command in a way that preserves the
current `SSH_CONNECTION` environment variable through `sudo`; Moriarty uses the
peer address and port to scope its SSH allowance. Do not enable a new firewall
remotely unless you have verified the resulting access path.

`MORIARTY_ROOT` is a test-only filesystem prefix. It confines backup discovery
and file targets, but does not virtualize the host kernel, NetworkManager or
systemd. Tests using it must mock `sysctl`, `nmcli` and `systemctl`.
- `dig` comes from the `bind` package, installed by phase 1 if missing

### Script options

`moriarty.sh`:

| Option | Description |
|--------|-------------|
| `--profile balanced` | Default: strong hardening with live-media compatibility |
| `--profile strict` | Adds kexec/panic hardening, disables SysRq, and blocks `squashfs`/`udf` |
| `--performance none` | Default: no qdisc, congestion-control or TCP tuning; removes previous Moriarty tuning files |
| `--performance bbr` | Opt-in: BBR congestion control plus `fq` when BBR is available |
| `--performance balanced` | Opt-in: BBR/`fq` plus `tcp_max_syn_backlog=8192` and `tcp_slow_start_after_idle=0` |
| `--skip-modules` | Do not write the modprobe blacklist |
| `--skip-network` | Do not modify NetworkManager at all. With DNS active, the run stops before changing the resolver unless `main.dns=none` is already effective |
| `--skip-identity` | Do not change NetworkManager MAC/DHCP/IPv6 identity (defaults and profile fields); DNS policy still applies |
| `--skip-dns` | Do not install or configure `dnscrypt-proxy`, `/etc/resolv.conf`, or the NetworkManager DNS drop-in/profiles |
| `--skip-avahi` | Do not change Avahi publishing |
| `--skip-ufw` | Do not align `/etc/ufw/sysctl.conf` |
| `--force-profile-dns` | Also clear DNS on manual/static profiles |
| `--force-profile-identity` | Set stable identity per profile, not only as defaults |
| `--no-rollback` | Keep partial changes if a phase fails |
| `-n`, `--dry-run` | Show phases, files to write, connectivity needs and pending-reboot items without changing the system (not a value-by-value diff) |
| `--check` | Audit the current state without changing anything; exits non-zero on any error |
| `--check-resolvers` | Only re-verify pinned resolver metadata (for timers); exits non-zero on failure |
| `--audit-network` | Read-only report of listening sockets, firewall-manager state, nftables/iptables policies and resolver routing |
| `--audit-security` | Read-only report of CPU microcode package/revision and `arch-audit` findings (30-second timeout) |
| `--audit-time` | Read-only report of active time daemons, Chrony sources/tracking and NTS authentication metadata |
| `--audit-fingerprint` | Read-only inventory of selected TCP/IP sysctls, locale/timezone inputs and browser executables; no spoofing or uniqueness score |
| `--enable-chrony-nts` | Opt in to Chrony with authenticated NTS sources; requires working NTS-KE/NTP connectivity and a sufficiently accurate initial clock |
| `--enable-firewall` | Opt in to the UFW inbound firewall profile; preflights existing firewall managers/rulesets and detected SSH access |
| `-y`, `--yes` | Do not ask for confirmation |
| `--no-color` | Disable colored output |
| `-h`, `--help` | Show help and exit |
| `-V`, `--version` | Show version and exit |

`moriarty-restore.sh`:

| Option | Description |
|--------|-------------|
| `-n`, `--dry-run` | Show what would be restored without writing |
| `-l`, `--list` | List available backups |
| `-y`, `--yes` | Skip the confirmation prompt |
| `--no-color` | Disable colored output |
| `-h`, `--help` | Show help and exit |
| `-V`, `--version` | Show version and exit |

Restore also accepts an optional backup directory; without one it selects the
newest `/root/moriarty-backup.*`.

## Behavior & safety

- Every file overwritten is backed up first to `/root/moriarty-backup.<timestamp>/`, preserving its path inside `/etc`; the manifest drives `moriarty-restore.sh`.
- If a phase fails after `/etc/resolv.conf` and the NetworkManager DNS file have been repointed at dnscrypt, both are restored before exit, so a failed run does not leave the machine without a working resolver.
- dnscrypt configuration is validated with `dnscrypt-proxy --check` before the service is enabled; a broken config aborts instead of starting a dead proxy.
- Resolver metadata is verified immediately after dependency installation and before any Moriarty-managed host configuration changes. The lookup is bounded by a 30-second timeout plus a 5-second kill grace period. The signed resolver-list cache is refreshed every 72 hours and considered fresh for 168 hours; if refresh fails, dnscrypt-proxy can still fall back to a cache whose Minisign signature verifies, even when stale. A first run without a valid cache or source access stops before host configuration changes.
- Package installation is bounded by 300 seconds plus a 10-second kill grace period, even if pacman is configured with `DisableDownloadTimeout`. `--check` re-validates it, and `moriarty.sh --check-resolvers` (exit non-zero on failure) can run from a systemd timer to catch drift after the resolver list updates; see `docs/USAGE.md`.
- Verification queries the real system path (`/etc/resolv.conf`) and reports `systemd-resolved` upstreams different from `127.0.0.1` or `::1`, instead of scanning a hard-coded list of addresses.
- `--check` audits hardening sysctl, the enabled performance profile, NetworkManager identity and effective `main.dns`, IPv4/IPv6 profile DNS, DNS service and resolution path, module rules, Avahi `[publish]`, and UFW's sysctl file. Any `ERROR` (mismatch, missing file, rejected value, inactive DNS) makes it exit non-zero; components omitted with `--skip-*` are not reported as failures.
- Spare `systemd.link` rules created by older Moriarty versions are removed, so only the NetworkManager identity layer remains.
- Settings persist across reboots. The MAC and DHCP identity change after every reboot; the assigned IP address is still chosen by the DHCP server.
- By default UFW is not installed or enabled; only its sysctl override file is aligned. The explicit `--enable-firewall` option is the exception and applies the documented basic inbound profile.
- `--audit-network`, `--audit-security`, `--audit-time` and `--audit-fingerprint` are separate, read-only diagnostics. They do not spoof host/browser fingerprints or prevent DNS bypasses; `--audit-security` does not install microcode or replace a vulnerability scanner.
- Verification is a functional check, not a security audit; successful DNS resolution does not prove that no traffic leaks outside the proxy.

> [!WARNING]
> The script replaces system-wide DNS and network configuration. Review before running on managed systems, containers, VMs, static-IP deployments, or machines using 802.1X or captive portals. Encrypted DNS hides the resolver from the network, not the destination: the TCP connections and, in most cases, the HTTPS SNI remain visible. This is not an anonymity tool.

## Security model and testing

Host hardening and network privacy are separate goals, and neither is a promise
of anonymity. [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) lists, for every
component, what it protects against, from which actor, and under which
conditions. [`docs/TESTING.md`](docs/TESTING.md) separates what CI actually
covers from the integration scenarios that still need to be run on real
hardware; do not read the pending matrix as passing results.

<div align="center">
<i>“He is the organiser of half that is evil and nearly all that is undetected.”</i>
</div>
