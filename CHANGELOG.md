# Changelog

## 2.6.2

### Fixed
- DNS verification reports a missing `dig` command as missing instead of
  two misleading query-failure mismatches.
- The SSH firewall preflight strips IPv6 zone identifiers from the peer
  before handing it to UFW, whose address validator rejects scoped
  addresses such as `fe80::1%eth0`.

### Documentation
- Microcode early-loading guidance is generator-agnostic (mkinitcpio,
  dracut and UKI boot images) in the security audit and usage docs.
- Loopback DNS verification ignores zone identifiers on loopback tokens
  from `resolvectl dns` output.
- `resolv.conf` verification tolerates a trailing inline comment on the
  loopback nameserver line.
- Avahi verification tolerates trailing inline comments on the
  `disable-publishing` value.

## 2.6.1

### Fixed
- `verify_dns` now splits space-separated `resolvectl dns` output correctly.
  With the global newline/tab IFS, multiple servers on one line were joined
  into a single token, causing false foreign-DNS mismatches and hiding real
  foreign servers listed after a loopback. Wrapped continuation lines are
  checked too.
- `--check` now distinguishes sysctl keys that exist but cannot be read
  without root (`0600` entries under `/proc/sys`) from keys genuinely absent
  from the kernel, instead of reporting both as unsupported.
- Confirmation prompts trim whitespace around the typed answer and treat
  EOF as declining, instead of aborting on answers such as `y `.
- Chrony/UFW preflight builders and their verification reads now honor
  `MORIARTY_ROOT` through `hostpath`, so they can be tested against an
  isolated root without real root privileges.
- `--check --enable-firewall` now verifies the managed UFW policies and
  IPv6 defaults even when UFW was already active, instead of reporting the
  pre-existing installation as unchecked.
- The Avahi and UFW sysctl setters honor dry-run without creating temporary
  files in the managed directories or replacing the managed files.
- Restore no longer issues a start for a masked unit that is already
  active before re-applying its mask.
- UFW sysctl verification ignores trailing inline comments in
  `/etc/ufw/sysctl.conf` values.
- `write_file` creates its temporary file before recording the backup
  manifest entry, so a failed temporary creation leaves no spurious entry.
- Network audit joins multi-token `ss` process columns with spaces instead
  of newlines under the global IFS.
- Restore dry-runs take a shared lock before reading backup metadata, so
  validation cannot observe a half-written manifest from a concurrent apply.
- `--check` retains only the five newest saved reports in `/tmp`.
- The SSH firewall preflight refusal now explains both the remote case
  (preserve `SSH_CONNECTION` through sudo) and the local-console case
  (temporarily stop `sshd.service`/`sshd.socket`). The refusal itself is
  unchanged.
- Pending `kernel.unprivileged_bpf_disabled=2` reports now name the exact
  drop-in files pinning `1` and note that a reboot alone will not clear
  the state while they remain.
- The SSH firewall preflight accepts IPv6 link-local peers with a zone
  identifier (for example `fe80::1%eth0`) in `SSH_CONNECTION`.
- Firewall verification reports a `missing` ufw command as missing instead
  of an unreadable status.
- `kernel.printk` verification no longer spawns `awk` per field.
- Restore stops socket units before their services, so a stopped service
  cannot be reactivated on demand by its still-active socket.
- `--check` takes a shared lock on the apply/restore lock file (best
  effort) so a timer-driven check does not observe a half-applied state.
- NetworkManager profile modification failures now record the native
  `nmcli` error in the report instead of only a generic message.
- Enabling the firewall also snapshots the UFW before/after rule files
  when present.

### Documentation
- Record sanitized real-system evidence (lint, full test suite, apply plus
  reboot persistence and per-boot identity rotation on an Arch variant over
  wired Ethernet) under `docs/evidence/`, and mark I6/I12 accordingly in
  `docs/TESTING.md`.
- Add `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` and issue/PR templates; pin
  the CI checkout action by commit SHA.
- Add an Arch `PKGBUILD` (with a `--check-resolvers` systemd timer) under
  `packaging/` and CI badges to the README.
- Document cold-start clock skew, and the bridged-VM caveat for the strict
  ARP sysctls, in `docs/COMPATIBILITY.md`.

## 2.6.0

### Added
- Added read-only `--audit-time` and `--audit-fingerprint` diagnostics for
  Chrony/NTS state and selected host TCP/IP fingerprint inputs.
- Added opt-in `--enable-chrony-nts`, using Chrony's authenticated NTS sources
  and requiring authenticated source selection.
- Added opt-in `--enable-firewall` with UFW deny-incoming/allow-outgoing/
  deny-routed defaults, IPv6 support, manager/ruleset preflight and SSH
  lockout protection.
- Added rollback/restore integration, mocked regression coverage and CI
  inclusion for the new audit and control modules.

### Fixed
- Install the nftables userspace tool when the optional firewall is selected,
  so the ruleset preflight does not fail on hosts without the `nft` command.
- Verify NTS key establishment using non-zero KeyID, AEAD type and key length;
  a partial authentication row is no longer reported as a successful exchange.
- Remove duplicated source paths from Makefile lint/format targets.
- Isolate the UFW preflight test from a host-installed `ufw`, so local test runs
  do not depend on host root privileges.
- Align the documented distribution support, module policy counts and optional
  firewall scope with what is implemented and tested.

### Documentation
- Clarify that Arch Linux is the supported target; generic boot options and
  external sysctl drop-ins are accommodated on a best-effort basis, while
  other Arch-based derivatives are not officially supported or tested.
- Correct `make check` description, `--skip-avahi`/`--skip-ufw` placement, and
  the read-only versus root-required command behavior in `docs/USAGE.md`.

### Notes
- UFW is a basic inbound firewall, not an egress filter, DNS anti-leak rule set
  or VPN kill switch. Outbound DNS and HTTPS-based DoH remain permitted.
- Host fingerprint diagnostics do not spoof TCP/IP or browser properties and
  do not produce a browser uniqueness score.
- Chrony NTS requires a sufficiently accurate initial clock and working
  outbound NTS-KE/NTP connectivity.

## 2.5.0

### Added
- Added `--audit-network`, a read-only inventory of TCP/UDP listeners,
  firewall-manager/ruleset state, and system resolver routing.
- Added `--audit-security`, a read-only CPU microcode package/revision report
  and optional time-bounded `arch-audit` invocation.
- Added mocked regression coverage and integrated both audit libraries into
  syntax, ShellCheck, shfmt and CI checks.

### Notes
- Audit reports distinguish bind scope from actual Internet reachability and
  do not claim that a detected firewall blocks all traffic.
- Microcode package presence does not prove early initramfs loading. Neither
  audit mode applies configuration or installs software.

## 2.4.14

### Fixed
- Resolver metadata is preflighted after dependency installation but before any
  Moriarty-managed host configuration changes; enumeration is bounded by a
  30-second timeout plus a 5-second kill grace period.
- Bound pacman dependency installation to 300 seconds plus a 10-second kill
  grace period, even when DisableDownloadTimeout is configured.
- Explicitly set the resolver source cache freshness window to 168 hours and
  refresh every 72 hours; on failed refresh, a signature-valid cached source
  remains a startup fallback even when stale.
- Refuse DNS takeover when competing network managers are active, including
  systemd-networkd, dhcpcd/netctl instances, ConnMan, and iwd's built-in
  network configuration.
- Validate captured NetworkManager snapshots before apply begins and again before
  either rollback helper replays them; malformed or truncated state cannot
  partially modify profiles.
- Write NetworkManager snapshots to private temporary files and atomically
  publish them only after capture completes.
- Skip systemd operations for units recorded as not-found, avoiding false
  rollback failures for optional services absent at backup time.
- Add regression coverage for bounded package and resolver downloads,
  DNS cache freshness, manager conflicts, atomic snapshot capture and
  validation, malformed rollback data, and not-found systemd units.

## 2.4.13

### Fixed
- Restore validates auxiliary snapshot structure and values before changing managed files, including duplicate records, NetworkManager DNS policies, canonical UUIDs and systemd states.
- Manifest and runtime snapshot readers process a final record without a trailing newline; restore applies the validated manifest copy rather than reopening the original.
- Symlink checksums are compared against the exact backup encoding, preserving trailing newline bytes.
- Existing parent-directory permissions are preserved, while missing restore parents are created with the intended mode.
- Systemd restoration handles persistent/runtime masks and active masked units, and records linked-unit source paths so linked and linked-runtime states can be restored.
- Added regression coverage for malformed snapshots, directory modes, symlink checksum ambiguity, unterminated records and systemd state transitions.

## 2.4.12

### Fixed
- Centralized logging, command execution, temporary-file cleanup and the
  NetworkManager, sysctl and systemd restore operations in `lib/common.sh`.
- Moved the managed-path allow-list into `lib/restore-policy.sh` and validate
  paths during backup creation, preventing backups that standalone restore
  would later reject.
- Removed obsolete legacy path identifiers and renamed the NetworkManager
  identity restore helper consistently across both entry points.
- Added regression coverage for managed-path validation and included the new
  shared library in syntax, ShellCheck and formatting checks.


## 2.4.11

### Fixed
- `MORIARTY_ROOT` now strictly confines backup discovery, listing and explicit
  backup validation to the isolated root. Restore cannot silently select or
  accept a real `/root/moriarty-backup.*` directory.
- Documented that `MORIARTY_ROOT` redirects filesystem paths only; tests must
  mock system and kernel tools because it does not virtualize host services.
- Added regression tests for host-backup listing, implicit fallback and
  explicit paths outside the isolated root.

## 2.4.10

### Fixed
- The standalone restore now validates the contents of NetworkManager, sysctl
  and systemd auxiliary snapshots before changing any managed file. Invalid
  UUIDs, disallowed fields/keys/units or malformed Base64 data are rejected
  during preflight instead of aborting after a partial restore.
- Added a regression test proving a corrupt NetworkManager identity snapshot
  cannot leave manifest-managed files partially restored.
- The preflight parses tab-delimited snapshots using an explicit tab byte before validation.
- Corrupt Base64 test fixtures now use literal percent strings without printf format ambiguity.
- Apply and restore script versions are checked by the regression suite.

## 2.4.9

### Fixed
- The read-only performance check now reports the specific reason BBR settings
  are unavailable. An installed but unloaded `tcp_bbr` module is no longer
  followed by the misleading generic "no settings are applicable" warning.
  `--check` still does not load modules or change the system.

## 2.4.8

### Fixed
- Restore allowlists for sysctl keys, NetworkManager identity fields and
  systemd units now live in `lib/restore-policy.sh`, shared by apply rollback
  and standalone restore. A newly managed setting can no longer be accepted
  by one restore path and rejected by the other because of a stale copy.
- CI, formatting and tests now include the shared restore policy file.

## 2.4.7

### Fixed
- `--check --performance bbr` now distinguishes a BBR module that exists on
  disk but is not loaded from a kernel where the module is unavailable.
  Checks remain read-only; they do not invoke `modprobe` or change runtime
  state.
- Added a fixture test for the installed-but-unloaded module case.

## 2.4.6

### Fixed
- Rollback helpers no longer call `exit` on malformed NetworkManager, sysctl
  or systemd snapshots. They warn, return failure, and let rollback continue
  restoring independent state.
- `rollback_changes` now returns a failure status when any restoration step
  is incomplete; it previously printed warnings but always returned success.
- Added a regression test proving that a corrupt identity snapshot does not
  prevent sysctl and systemd restoration from running.

## 2.4.5

### Fixed
- `moriarty-restore.sh` now replays manifest entries in reverse order,
  matching apply rollback and preserving last-created-first-removed ordering
  if managed paths gain dependencies in the future. The current allowlist
  contains files only, so this is a forward-compatibility safeguard.

## 2.4.4

### Fixed
- `moriarty-restore.sh` discovers and validates backups under
  `$MORIARTY_ROOT/root` when running against an isolated root.
- The restore integration test now keeps its backup inside the fixture root
  and exercises automatic backup discovery.

## 2.4.3

### Fixed
- `--check` retries direct DNSCrypt queries instead of failing on a single
  transient lookup error. The readiness check during installation uses the
  same helper with a longer retry budget, and the query result is captured
  directly rather than passed through a `grep -q` pipeline under
  `pipefail`.
- Added regression coverage for a first-query failure followed by a successful
  response, and for a resolver that remains unavailable after all retries.

## 2.4.2

### Fixed
- `kernel.printk` verification accepts a lower console_loglevel (field 1)
  when fields 2-4 match. Boot options such as `loglevel=0` or
  Plymouth lower it after sysctl runs; that only prints less to the console,
  so `--check` no longer reports a mandatory mismatch for it. Higher field 1
  or any drift in fields 2-4 still fails.

## 2.4.1

### Fixed
- `load_and_verify_sysctl` no longer blames Moriarty files for errors from
  other providers. It used to run `sysctl --system` and, when that exited
  non-zero (for example the `Operation not permitted` from a pre-existing
  sysctl drop-in pinning `kernel.unprivileged_bpf_disabled=1`), grep the
  log for Moriarty's basename — which always matches the `* Applying ...`
  line — and abort with a rollback. Each Moriarty file is now loaded with
  `sysctl -p` individually (tolerating only the locked `1`→`2` BPF migration),
  `--system` is best-effort, and a foreign file pinning
  `unprivileged_bpf_disabled=1` is reported as a warning instead.

## 2.4.0

### Fixed
- `--skip-network` no longer leaves NetworkManager free to overwrite
  `/etc/resolv.conf` while Moriarty switches it to dnscrypt. The flag now means
  "do not touch NetworkManager": with DNS active, Moriarty requires
  `main.dns=none` to be effective in `NetworkManager --print-config` and aborts
  before changing the resolver otherwise.
- Added `--skip-identity` to preserve MAC/DHCP/IPv6 identity while still
  applying DNS policy. Contradictory flag combinations are rejected before any
  change.
- The effective `main.dns` value is parsed from the merged NetworkManager
  configuration (not just from the presence of `90-dns-none.conf`), so a later
  file overriding `dns=default` is detected and reported as a mismatch.

- `--check` now returns non-zero on any error, not only on mandatory sysctl
  failures. It audits the hardening profile, the enabled performance profile,
  NetworkManager identity and effective `main.dns`, IPv4 and IPv6 profile DNS,
  DNS service/queries/resolv.conf/upstreams, module rules (missing module vs
  missing rule), Avahi `[publish]` and service state, UFW's sysctl file, and
  managed file presence gated by `--skip-*`. Skipped components are reported
  as info and do not cause false errors.
- `MORIARTY_ROOT` lets `--check` run against a fixture tree; apply never
  redirects writes.
- Restore validates v2 manifest fields strictly before writing anything:
  `created` entries must use `-`, `modified` files must use lowercase 64-hex
  SHA-256, symlink payloads must use a valid `link:<base64>` value matching
  `readlink`, and rows must have exactly 3 non-empty columns. The old
  tautological `[[ "$extra" == * ]]` check is gone.
- Registered temp files (Avahi/UFW staging, resolver list, sysctl filter,
  check candidates) are removed on exit. `MORIARTY_ROOT` also redirects
  restore targets for isolated tests.
- Tests now run a real restore into an isolated root with mocked
  `systemctl`/`nmcli`/`sysctl` and cover the invalid-manifest cases above.
- DNSCrypt maintenance: the resolver list now also uses the jsDelivr mirror
  (Minisign signature still required), and the signing key follows the
  installed version — Minisign 2 on dnscrypt-proxy ≥ 2.1.22, classic key on
  older versions.
- Pinned-resolver metadata is re-validated by `--check` and by the new
  `--check-resolvers` mode (for systemd timers), catching drift after
  background list refreshes instead of trusting apply-time validation forever.
- Documented plain-DNS bootstrap recurrence, declared (not proven) no-log/
  DNSSEC properties, trusted-upstream DNSSEC validation, and the
  `cache_min_ttl=2400` trade-off.
- `--dry-run` now lists the files it would write (respecting `--skip-*` and
  `--performance`), whether connectivity is needed, and which effects stay
  pending until reboot (module policy, identity rotation, BBR load, strict
  `kexec_load_disabled`). It is still a plan summary, not a full diff.

### Changed
- Removed `net.ipv4.conf.*.arp_filter=1` and
  `net.ipv4.tcp_synack_retries=2` from the `balanced` profile; neither is a
  universal hardening control and both can harm multi-interface or lossy links.
- `kernel.sysrq=0` now applies only to `strict`; `balanced` preserves the
  kernel value.
- Network performance tuning is opt-in via `--performance none|balanced|bbr`
  and defaults to `none`. A default hardening run no longer changes qdisc,
  congestion control or TCP tuning and removes previous Moriarty performance
  files (backed up). Documented the availability trade-offs of `oops_limit`,
  `panic`, SysRq and IPv6-only/LAN discovery.

## 2.3.4

### Fixed
- Resolver metadata verification now fails closed. If `dnscrypt-proxy -list`
  fails or exceeds the 30-second timeout, the run aborts instead of continuing
  with unverified resolvers. A missing config or a missing `timeout` command is
  also fatal. This matches the documented DNSSEC/no-log requirement; there is
  no offline fallback because the project does not keep a separately validated
  signed cache.

### Changed
- `--dry-run` now marks each phase as skipped when the matching `--skip-*`
  flag is used, instead of describing work that would not run.

### Tests
- `tests/run.sh` now asserts that apply and restore share the same lock file,
  that the transaction starts before `ensure_bbr_module`, that resolver
  metadata verification fails closed, and that `--dry-run --skip-dns` reports
  the skip.

## 2.3.3

### Fixed
- `--skip-dns` no longer writes `90-dns-none.conf`, clears per-profile DNS, or
  verifies the resolver path. The NetworkManager drop-in is only written when
  the DNS phase is enabled, and a leftover drop-in from a previous run is
  reported instead of silently kept.
- The transaction now starts before loading `tcp_bbr` and writing
  `/etc/modules-load.d/99-moriarty-bbr.conf`, so a failure in the dependency
  phase rolls those changes back instead of leaving them behind.
- Apply and restore share `/run/lock/moriarty.lock`, so the two operations can
  no longer run at the same time.
- `kernel.unprivileged_bpf_disabled` is set to `2` instead of `1`: unprivileged
  BPF stays disabled, but the value can be reverted without a reboot, which
  keeps restore meaningful. A host that already has `1` (set by 2.3.2) cannot
  change it until reboot; the run persists `2`, reports it as `pending-reboot`,
  and the next boot applies it.
- Documented reversibility per change, including `kernel.kexec_load_disabled`
  in the strict profile and modules loaded by Moriarty. `moriarty-restore.sh`
  now names an irreversible setting in its final warning.

### Documentation
- README now documents every CLI option for `moriarty.sh` and
  `moriarty-restore.sh`: profiles, component skips, force flags,
  `--no-rollback`, `--dry-run`, `--check`, and the restore options.

## 2.3.2

### Fixed
- Avahi: `disable-publishing` is now written to `[publish]`, the only section
  where avahi accepts it, and stray copies in `[server]` are removed. This
  fixes `avahi-daemon` failing with
  `Invalid configuration key "disable-publishing" in group "server"`.
- Avahi restart clears a previous `start-limit-hit`, so re-running Moriarty
  recovers a unit that an older invalid configuration left failed.
- BBR: `tcp_bbr` is loaded with `modprobe` and persisted through
  `/etc/modules-load.d/99-moriarty-bbr.conf`, so
  `net.ipv4.tcp_congestion_control=bbr` also works after a reboot. Previously
  the script only inspected the loaded-module list and reported BBR as
  unavailable.
- The sysctl summary now counts and verifies the performance profile too, so a
  performance mismatch is no longer silently ignored.

### Documentation
- Add `docs/THREAT-MODEL.md`: per-component matrix of what each feature
  protects against, from which actor, and under which conditions, including an
  explicit privacy-versus-security section.
- Expand `docs/TESTING.md` with the integration matrix that still has to be run
  on real hardware, the current CI gaps, and an evidence collection protocol.
  Pending rows are marked as such, not as passing results.

## 2.3.1

Security and reliability rework.

### Added
- Per-key sysctl apply and verification with clear `applied`, `unsupported`,
  `rejected`, and `mismatch` statuses.
- `--profile balanced|strict`.
- Component skips (`--skip-modules`, `--skip-network`, `--skip-dns`,
  `--skip-avahi`, `--skip-ufw`).
- `--check` audit mode.
- `--force-profile-dns` and `--force-profile-identity`.
- `--no-rollback`.
- SHA-256 signed manifest (version 2) with v1 backward compatibility.
- NetworkManager connection profiles and identity snapshot backup/restore.
- Systemd service-state snapshot and restore.
- Runtime sysctl-value restore.
- Legacy configuration cleanup with automatic backup.
- Resolver metadata verification using `dnscrypt-proxy -list`.
- `make check`, `make test`, tests/run.sh, SECURITY.md and additional docs.

### Changed
- Backup path is now timestamped plus a random suffix and stores META data.
- Verification uses the system resolver path and reports foreign resolved DNS.
- NetworkManager file renamed to `00-moriarty-identity.conf`; old files cleaned up.
- Sysctl files renamed to `99-moriarty-hardening.conf` and
  `99-moriarty-performance.conf`; old files cleaned up.
- Module policy renamed to `99-moriarty-blacklist.conf`; old policy cleaned up.
- Avahi and UFW handling remain clearly separate from firewall enrollment.

### Fixed
- Test suite no longer depends on a local temporary directory or on
  `python3`; it uses a private temporary directory and `awk`, so the CI
  `tests` job passes on a clean `archlinux:latest` container.
- sysctl errors are no longer hidden.
- NetworkManager profile DNS changes are now backed up and restored.
- Manifest paths, ownership, mode and payload checksums are validated.
- Restore path validation now rejects symlink escapes.
- UFW sysctl alignment uses atomic writes.
- `connection.stable-id` and other identity values survive clear DNS failures.
