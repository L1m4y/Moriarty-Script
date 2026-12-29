.PHONY: check lint test format

check: lint test

lint:
	bash -n moriarty.sh
	bash -n moriarty-restore.sh
	bash -n tests/run.sh
	bash -n lib/restore-policy.sh lib/common.sh lib/network-audit.sh lib/security-audit.sh lib/time-audit.sh lib/fingerprint-audit.sh lib/network-controls.sh
	shellcheck -x moriarty.sh moriarty-restore.sh lib/restore-policy.sh lib/common.sh lib/network-audit.sh lib/security-audit.sh lib/time-audit.sh lib/fingerprint-audit.sh lib/network-controls.sh tests/run.sh
	shfmt -d -i 2 -ci moriarty.sh moriarty-restore.sh lib/restore-policy.sh lib/common.sh lib/network-audit.sh lib/security-audit.sh lib/time-audit.sh lib/fingerprint-audit.sh lib/network-controls.sh tests/run.sh

test:
	bash tests/run.sh

format:
	shfmt -w -i 2 -ci moriarty.sh moriarty-restore.sh lib/restore-policy.sh lib/common.sh lib/network-audit.sh lib/security-audit.sh lib/time-audit.sh lib/fingerprint-audit.sh lib/network-controls.sh tests/run.sh
