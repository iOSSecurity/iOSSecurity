.PHONY: help verify stats test sast-selfcheck check-links all

PYTHON ?= python3

help: ## Show available repository quality and security tool commands
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

verify: ## Run Markdown link, YAML, JS, Python syntax & rule integrity validation
	$(PYTHON) scripts/verify_repo.py

stats: ## Run validation and display quantitative repository dashboard
	$(PYTHON) scripts/verify_repo.py --stats

test: ## Run all unit test suites (04 binary/IPA + 06 SAST/privacy + 07 forensics + scripts CLI)
	$(PYTHON) -m unittest discover -s 04-iOS安全工具/scripts -p "test_*.py" -v
	$(PYTHON) -m unittest discover -s 06-iOS代码审计/scripts -p "test_*.py" -v
	$(PYTHON) -m unittest discover -s 07-iOS病毒分析/scripts -p "test_*.py" -v
	$(PYTHON) -m unittest discover -s scripts -p "test_*.py" -v

sast-selfcheck: ## Verify zero false positives on compliant Swift/ObjC fixtures
	$(PYTHON) 06-iOS代码审计/scripts/ios_sast_scan.py 06-iOS代码审计/rules/tests/secure_sample.swift --fail-on-error
	$(PYTHON) 06-iOS代码审计/scripts/ios_sast_scan.py 06-iOS代码审计/rules/tests/secure_sample.m --fail-on-error

check-links: ## Run live concurrent HTTP & GitHub redirect/404 audit on all external URLs
	$(PYTHON) scripts/verify_repo.py --check-external

all: stats test sast-selfcheck ## Run complete local CI validation pipeline
