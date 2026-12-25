.PHONY: check replay compare
export SOURCE

check:
	python3 -IB -m unittest discover -s tests

replay:
	python3 -IB src/replay.py

compare: check
	python3 -IB checks/compare.py

PROJECTS ?= $(abspath ..)
STATE ?= $(HOME)/.local/state/symphony-local
export PROJECTS STATE
.PHONY: handshake probe rehearsal observe upstream
handshake:
	python3 -IB checks/codex.py
probe:
	nix run --offline --no-update-lock-file .#probe -- both
rehearsal:
	nix shell --offline --no-update-lock-file .#symphony .#probe-tools -c python3 -IB checks/local_flow.py
observe:
	python3 -IB runtime/observe.py --projects "$$PROJECTS" --state "$$STATE"
upstream:
	python3 -IB runtime/observe.py --projects "$$PROJECTS" --state "$$STATE" --upstream

.PHONY: acceptance
acceptance: compare replay
	python3 -IB checks/acceptance.py "$$SOURCE" "$$PROJECTS"
