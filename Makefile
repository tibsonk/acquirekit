.PHONY: publish-check check-placeholders check-docs help install test test-unit lint check check-iac report check-diagrams diagrams docs docs-serve bandit audit demo format clean discovery security conflicts merge-plan tracker deploy

PYTHON ?= python3

help:
	@echo "AcquireKit - common targets"
	@echo "  install     Install runtime, dev and deploy dependencies (pip install -e .[dev,deploy])"
	@echo "  test        Run all tests"
	@echo "  test-unit   Run unit tests only"
	@echo "  lint        Run ruff and mypy"
	@echo "  check       Lint, type-check and test (what CI runs)"
	@echo "  diagrams    Render docs/architecture/sources/*.py to docs/images/ (needs Pillow: pip install -e .[docs])"
	@echo "  demo        Offline demo on sample data; reports go to ./demo-output/"
	@echo "  check-placeholders  Fail if <OWNER> or <REPOSITORY_URL> is still in a file (the release job runs it)"
	@echo "  publish-check  Release check: placeholders, stray files, IDs, e-mails, paths, size, make check"
	@echo "  check-docs  Check the paths named in the docs, then build the site (strict)"
	@echo "  docs        Build the docs site into ./site (mkdocs, strict)"
	@echo "  docs-serve  Serve the docs site on http://127.0.0.1:8000"
	@echo "  bandit      Run bandit on acquirekit (fails on medium and high)"
	@echo "  audit       Run pip-audit on installed dependencies (needs network)"
	@echo "  report      Build the combined HTML report from ./demo-output"
	@echo "  check-iac   cfn-lint, cfn-guard and an offline cdk synth (needs cfn-guard and Node)"
	@echo "  format      Auto-format with ruff"
	@echo "  clean       Remove caches and build artifacts"
	@echo "  discovery   Module 1: TARGET_ACCOUNT, ROLE_ARN, EXTERNAL_ID"
	@echo "  security    Module 2: INVENTORY (BASELINE optional)"
	@echo "  conflicts   Module 3: ACQUIRED_INVENTORY, PARENT_INVENTORY"
	@echo "  merge-plan  Module 4: INVENTORY, CONFLICTS, PARENT_ACCOUNT"
	@echo "  tracker     Module 5: PLAN"
	@echo "  deploy      Deploy CDK stacks (needs ACQUIREKIT_PARENT_ACCOUNT_ID)"

install:
	@$(PYTHON) -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else "Python 3.11 or newer is required")'
	$(PYTHON) -m pip install -e ".[dev,deploy]"

test:
	pytest tests/ -v --cov=acquirekit --cov-report=term:skip-covered

test-unit:
	pytest tests/unit -v

lint:
	ruff check acquirekit tests
	ruff format --check acquirekit tests
	mypy acquirekit

check: lint check-diagrams test

check-diagrams:
	$(PYTHON) scripts/check_diagrams.py

diagrams:
	$(PYTHON) docs/architecture/sources/render_all.py

check-placeholders:
	$(PYTHON) scripts/check_placeholders.py

publish-check:
	$(PYTHON) scripts/publish_check.py

check-docs:
	$(PYTHON) scripts/check_doc_paths.py
	$(MAKE) docs

docs:
	NO_MKDOCS_2_WARNING=1 mkdocs build --strict

docs-serve:
	NO_MKDOCS_2_WARNING=1 mkdocs serve

bandit:
	bandit -c pyproject.toml -r acquirekit -ll

audit:
	pip-audit

demo:
	$(PYTHON) -m acquirekit.cli demo --output-dir ./demo-output

report:
	$(PYTHON) -m acquirekit.cli report --input-dir ./demo-output

check-iac:
	cfn-lint acquirekit/iam/*.json acquirekit/iam/*.yaml
	cfn-guard test --rules-file acquirekit/iam/guard/acquirekit_iam.guard --test-data acquirekit/iam/guard/acquirekit_iam_tests.yaml
	cfn-guard validate --rules acquirekit/iam/guard/acquirekit_iam.guard --data acquirekit/iam/acquired_role.yaml --data acquirekit/iam/acquired_role.json --data acquirekit/iam/parent_role.json
	cd deploy/cdk && npx --yes aws-cdk@2 synth -q -c acquired_account_ids=111111111111

format:
	ruff format acquirekit tests
	ruff check --fix acquirekit tests

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache .coverage build dist site *.egg-info
	find . -type d -name __pycache__ -exec rm -rf {} +

OUTPUT_DIR ?= ./outputs
BASELINE ?= ./acquirekit/baselines/security_baseline.json

discovery:
	$(PYTHON) -m acquirekit.agent.tools.discovery \
		--target-account $(TARGET_ACCOUNT) \
		--role-arn $(ROLE_ARN) \
		--external-id $(EXTERNAL_ID) \
		--output-dir $(OUTPUT_DIR)

security:
	$(PYTHON) -m acquirekit.agent.tools.security \
		--inventory $(INVENTORY) \
		--baseline $(BASELINE) \
		--output-dir $(OUTPUT_DIR)

conflicts:
	$(PYTHON) -m acquirekit.agent.tools.conflicts \
		--acquired $(ACQUIRED_INVENTORY) \
		--parent $(PARENT_INVENTORY) \
		--output-dir $(OUTPUT_DIR)

merge-plan:
	$(PYTHON) -m acquirekit.agent.tools.merge_plan \
		--inventory $(INVENTORY) \
		--conflicts $(CONFLICTS) \
		--parent-account-id $(PARENT_ACCOUNT) \
		--output-dir $(OUTPUT_DIR)

tracker:
	$(PYTHON) -m acquirekit.agent.tools.tracker \
		--plan $(PLAN) \
		--output-dir $(OUTPUT_DIR)

deploy:
	./deploy/scripts/deploy_agent.sh
