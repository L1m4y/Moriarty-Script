# Security policy

## Scope

Moriarty modifies kernel parameters, module policy, NetworkManager identity
defaults, profile DNS, and resolver routing. With explicit opt-in flags it also
configures Chrony NTS and a UFW inbound firewall. It stores backups and reports
under `/root` with restrictive permissions.

## Threat model

- Protects local host information and DNS metadata from ordinary network
  observers.
- Does not provide anonymity: destinations, SNI, cookies, accounts, and
  connection metadata may still identify a user.
- Does not install or configure a firewall by default; it only aligns UFW's
  sysctl file. The explicit `--enable-firewall` option installs UFW and applies
  a basic inbound profile (deny incoming, allow outgoing, deny routed). It is
  not an egress filter, DNS anti-leak control or VPN kill switch.
- Does not cover already loaded kernel modules, built-in modules, or privileged
  `insmod`.

The full component-by-component matrix, including what each feature does not
protect against and the conditions it depends on, is in
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md). Integration coverage and its
current gaps are documented in [docs/TESTING.md](docs/TESTING.md).

## Release integrity

Releases are published from authenticated, annotated signed tags
(`vX.Y.Z`). The maintainer signs tags and commits with a dedicated SSH
signing key (fingerprint `SHA256:10TgT8vqaFceFlbLtAVDPstOx7FTHBgivrJDHK3DQb0`).
To verify a release locally, trust the signing public key through an
`allowed_signers` file containing:

```text
92685111+L1m4y@users.noreply.github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFspPRBAYW6zihDvJDLP2EEfZwW+t0icq2UF/YORpcHg L1m4y Moriarty-Script signing
```

```bash
git clone https://github.com/L1m4y/Moriarty-Script.git
cd Moriarty-Script
git config gpg.ssh.allowedSignersFile allowed_signers
git fetch --tags
git tag -v v2.6.1
```

Release assets also ship a `SHA256SUMS` file and an SSH signature over it.
Verify the tarball with `sha256sum --check SHA256SUMS` and the signature
with `ssh-keygen -Y verify -f allowed_signers -I 92685111+L1m4y@users.noreply.github.com -n Moriarty-Script -s SHA256SUMS.sig < SHA256SUMS`.
Checksums alone only prove consistency with the published file; the tag
signature is the authenticity anchor.

## Reporting vulnerabilities

Do not place exploit details in public issues. Use GitHub private vulnerability
reporting or contact the maintainer through the repository page.

Include the output of:

```bash
./moriarty.sh --check
cat /tmp/moriarty-check-report.txt
```

and sanitize hostname, addresses, and paths before sharing.
