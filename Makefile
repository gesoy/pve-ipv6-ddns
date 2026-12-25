VERSION := $(shell cat VERSION)
PYTHON ?= python3

.PHONY: test lint package clean install

test:
	$(PYTHON) -m unittest discover -s tests -v

lint:
	$(PYTHON) -m compileall -q src tests

package:
	rm -rf build dist
	mkdir -p build/ipv6sync-$(VERSION) dist
	cp -a src build/ipv6sync-$(VERSION)/
	cp -a packaging tests examples docs build/ipv6sync-$(VERSION)/
	cp -a .github install.sh uninstall.sh README.md CHANGELOG.md LICENSE VERSION Makefile pyproject.toml .gitignore build/ipv6sync-$(VERSION)/
	# 包内也放一份 web（已包含在 src/ipv6sync/web），无需重复
	cd build && tar -czf ../dist/ipv6sync-$(VERSION).tar.gz ipv6sync-$(VERSION)
	@echo "Built dist/ipv6sync-$(VERSION).tar.gz"
	@sha256sum dist/ipv6sync-$(VERSION).tar.gz 2>/dev/null || true

clean:
	rm -rf build dist __pycache__ src/ipv6sync/__pycache__ tests/__pycache__
