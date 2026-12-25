.PHONY: check replay compare
export SOURCE

check:
	python3 -IB -m unittest discover -s tests

replay:
	python3 -IB src/replay.py

compare: check
	python3 -IB checks/compare.py
