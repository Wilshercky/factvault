.PHONY: test lint check

test:
	node --test test/*.test.mjs

lint:
	@set -eu; \
	for dir in bin scripts src test; do \
		if [ -d "$$dir" ]; then \
			find "$$dir" -type f -name '*.mjs' | LC_ALL=C sort | while IFS= read -r file; do \
				node --check "$$file" || exit 1; \
			done; \
		fi; \
	done
	node scripts/clean-room-guard.mjs

check: lint test
