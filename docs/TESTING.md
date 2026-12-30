# Testing

## Automated checks (CI)

```bash
make lint        # syntax + shellcheck + shfmt
make test        # tests/run.sh
make check       # lint + test
```

`tests/run.sh` validates CLI behavior and `--check` against a fixture tree
(`MORIARTY_ROOT`) with mocked `sysctl`, `systemctl`, `dig`, `getent`,
`resolvectl`, `nmcli`, `NetworkManager` and `modprobe`: inactive DNSCrypt,
foreign `resolv.conf`, effective `dns=default`, residual IPv4/IPv6 profile DNS,
sysctl mismatches, unblocked modules, Avahi/UFW misconfiguration, performance
profile mismatches, missing files and skipped components are all exercised.
When run as root it also creates synthetic v2 backups to check manifest
checksums, ownership, permissions, path allow-listing, and symlink rejection,
plus strict v2 field validation (bad `created` checksum, empty/extra columns,
invalid or altered symlink payloads — all rejected before any write), and mocked
read-only network/security audit cases (loopback/wildcard/specific binds,
firewall tools, resolver output, CPU vendor/package detection, current-boot early-microcode journal evidence and
bounded `arch-audit` output), plus a real
restore against an isolated `MORIARTY_ROOT` with mocked service tools
(regular files, symlinks, `created` removal, NetworkManager/sysctl/systemd
replay, no temp files left).
It asserts structural invariants too: apply and restore share the same lock
file, `CHANGES_STARTED` is set before `ensure_bbr_module`, resolver metadata
verification fails closed, and `--dry-run` reports component skips. It uses a
private temporary directory and has no dependency beyond bash, coreutils,
`awk`, and `util-linux`.

`ci.yml` runs two jobs: Bash syntax, ShellCheck and shfmt on Ubuntu, and
`tests/run.sh` as root inside an `archlinux:latest` container. `shellcheck.yml`
runs `shellcheck -S warning`, Bash syntax checks and a dry run on pushes to
`main` and pull requests. The audit tests use command mocks; they do not
exercise a live firewall, external DNS path, bootloader or Arch Security Team
availability.

### What CI does not cover

- The container has no systemd, no NetworkManager, no avahi, and no kernel
  module tree. Everything behind `DRY_RUN=0` in the apply path (writing sysctl,
  restarting units, reloading NetworkManager, starting dnscrypt) is never
  exercised. Restore is exercised for real only against an isolated
  `MORIARTY_ROOT` with mocked tools; it never touches a host `/etc`.
- `--profile strict`, `--force-profile-*` and `--no-rollback` are not exercised
  end-to-end; `--skip-*` is covered through `--dry-run` output and `--check`
  fixtures, not by a real apply. The cloud VM/reboot/real-NetworkManager
  scenarios below are still mandatory before release.
- Nothing is tested against real hardware, Wi-Fi, IPv6, 802.1X, an actual NTS server, a live UFW ruleset or a reboot.

CI proves that the code is syntactically valid and that the manifest validation
logic behaves as intended. It does not prove that a full apply works.

## Integration matrix

The following scenarios must be exercised on a real Arch installation. Unless
a row says otherwise, the status column intentionally says **pending** and
must not be read as a passing result. The first recorded real-system evidence
covers I6 and I12 on an Arch variant over wired Ethernet (see
[`docs/evidence/prueba-pc-variante-arch.md`](evidence/prueba-pc-variante-arch.md));
that does not close those rows for an official Arch installation.

| ID | Scenario | Setup | Key checks | Status |
|----|----------|-------|------------|--------|
| I1 | Clean install, wired, DHCP v4 | Fresh Arch + NetworkManager, Ethernet | apply completes, DNS through dnscrypt, `--check` clean, no failed units | pending |
| I2 | Wi-Fi WPA2/WPA3 | Wireless profile, NetworkManager | same as I1; randomized MAC on the wireless device; no DHCP hostname sent | pending |
| I3 | IPv6 SLAAC | Network with router advertisements | privacy/temporary addresses, no EUI-64 IID, DNS over IPv6 still loopback | pending |
| I4 | Static address profile | Manual IPv4/IPv6 profile | default run skips the profile with a warning; `--force-profile-dns` clears DNS and keeps connectivity | pending |
| I5 | Corporate 802.1X / captive portal | WPA-Enterprise or portal network | 802.1X profile skipped; portal reachable; no silent DNS bypass | pending |
| I6 | Reboot persistence | Reboot after a clean apply | sysctl values, dnscrypt, resolved, NM identity, avahi, BBR survive; MAC and DHCP identity rotate | verified on an Arch variant, wired (see evidence); official Arch clean install pending |
| I7 | Interrupted apply | SIGINT/SIGKILL between phases | next run works; a failed phase rolls back resolver files unless `--no-rollback` | pending |
| I8 | Restore | Apply, then `moriarty-restore.sh` | files, NM profiles, runtime sysctl, and unit states return; DNS keeps working | pending |
| I9 | Upstream failure | Block the DNSCrypt/DoH upstreams | no plaintext fallback; failure is explicit | pending |
| I10 | BBR | Kernel with `tcp_bbr` as a module | module loads, `bbr` is active, `/etc/modules-load.d/99-moriarty-bbr.conf` exists, survives reboot | pending |
| I11 | Avahi | Avahi installed and enabled | config accepted, service and socket active, `disable-publishing` in `[publish]` only | pending |
| I12 | Identity rotation | Two reboots on the same network | MAC and DHCP identifiers change across boots, stable within a boot | verified on an Arch variant, wired, via NetworkManager journal across boots (see evidence); official Arch pending |
| I13 | `--skip-dns` | Applied system or clean install | `90-dns-none.conf` is not written, per-profile DNS and `resolv.conf` stay untouched, and a previous drop-in triggers a warning | pending |
| I14 | Concurrent apply and restore | Two terminals | The second process exits on the shared lock; no interleaved writes | pending |
| I15 | Resolver metadata failure | Block `dnscrypt-proxy -list` or make it exceed 30 s | the run aborts and rolls back instead of switching to unverified resolvers | pending |
| I16 | BPF migration from 2.3.2 | Host with `kernel.unprivileged_bpf_disabled=1` | run reports `pending-reboot`, persists `2`, and after one reboot `sysctl -n` returns `2` and `0` is accepted | pending |
| I17 | Performance opt-in | Default run, then `--performance balanced` | default leaves qdisc/congestion untouched and removes tuning files; opt-in applies BBR/`fq` and reboot keeps them only when requested | pending |
| I18 | Resolver drift after list refresh | Older cached list with a resolver later removed/changed | `--check-resolvers` (timer) exits non-zero and names the resolver; no silent switch | pending |
| I19 | LAN discovery / IPv6-only | LAN with NAS/printer; IPv6-only network | `.local`/short names limitations documented and detected; IPv6-only shows upstreams/bootstrap unreachable instead of silent plaintext fallback | pending |
| I20 | `--dry-run` fidelity | Each `--skip-*` combination | listed files/connectivity/pending-reboot match the real apply; no changes made | pending |
| I21 | Chrony NTS | Accurate RTC and reachable NTS servers | TCP 4460 NTS-KE succeeds; `chronyc -N authdata` has non-zero KeyID/type/key length; no unauthenticated source selected; restore returns prior time service state | pending |
| I22 | UFW first enable | Clean local Arch host with no existing ruleset | IPv4/IPv6 default policies match; outgoing connectivity remains; inbound probes are blocked; restore returns original service/config state | pending |
| I23 | UFW SSH safety and conflicts | SSH session, active nftables/firewalld or pre-existing rules | SSH exception is scoped to peer/port; missing SSH context and competing/non-empty rulesets abort before host changes | pending |
| I24 | DNS bypass limitation | UFW enabled with default allow outgoing | demonstrate direct DNS/DoT/DoH are not blocked; docs must not claim DNS anti-leak protection | pending |

## How to record evidence

For each row, attach a short, sanitized report to an issue, a release note, or a
file under `docs/evidence/`. Do not paste raw machine output without removing
hostname, MAC addresses, public IPs, SSIDs, and usernames.

Record at least:

```bash
git rev-parse --short HEAD
bash moriarty.sh --version
uname -r
nmcli --version
dnscrypt-proxy -version
```

Then the result of the run and of the verification:

```bash
sudo bash moriarty.sh
sudo bash moriarty.sh --check
systemctl --failed
resolvectl status
ip -brief address
nmcli connection show
sysctl net.ipv4.tcp_congestion_control net.core.default_qdisc
```

For I6 and I12, repeat the relevant commands after a reboot and note what
changed. For I7 and I8, keep the backup directory path and the restore output.

## Status

As of the last documentation update, the repository contains one recorded
real-system evidence file (`docs/evidence/prueba-pc-variante-arch.md`):
I6/I12 verified on an Arch variant over wired Ethernet, plus read-only modes
and the full test suite on that machine. There are still no recorded results
for an official Arch clean installation, Wi-Fi, IPv6 SLAAC or the opt-in
Chrony/UFW paths. Treat the rest of the matrix as a protocol to follow, not
as evidence that has already been collected.
