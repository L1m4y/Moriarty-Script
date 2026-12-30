# Contributing

Moriarty is a Bash project that modifies kernel parameters, NetworkManager
identity and system-wide DNS. Changes that look harmless interact with real
boot, networking and recovery paths, so small and verifiable is better than
broad.

## Development setup

```bash
make check   # bash -n + ShellCheck + shfmt, then tests/run.sh
make lint    # syntax and style only
make test    # test suite only
```

You need Bash, ShellCheck and shfmt (the `Makefile` pins the style:
`shfmt -i 2 -ci`). The scripts must always be invoked through Bash
(`bash moriarty.sh`), never `sh`, regardless of your interactive shell.

Test-only hooks such as `MORIARTY_ROOT` exist to exercise `--check`, the
audits and restore against fixture trees with mocked `sysctl`, `systemctl`,
`nmcli` and friends. They never redirect apply writes.

## Ground rules

- Keep changes focused; one concern per commit, Conventional Commits style.
- Preserve behavior for `--dry-run`, `--check` and the audits: the audit and
  check modes must stay read-only.
- Any new managed file needs a backup before it is overwritten and a restore
  path exercised in `tests/run.sh`.
- Update `docs/TESTING.md` when coverage changes, and `CHANGELOG.md` for
  user-visible behavior.
- Do not claim integration scenarios passed unless you ran them. Record
  sanitized evidence under `docs/evidence/` (no hostname, MACs, IPs, SSIDs,
  usernames or raw audit logs) and describe exactly what was tested, on what
  system, and what remains pending.

## Reporting bugs

Include the output of `bash moriarty.sh --version`, `bash moriarty.sh --check`
(run with sudo for a complete result) and the sanitized `--check` report, plus
kernel, NetworkManager and dnscrypt-proxy versions. Never attach raw logs
without removing personal data.

Security vulnerabilities: follow `SECURITY.md` instead of opening a public
issue.
