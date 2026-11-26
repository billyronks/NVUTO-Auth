PYTHON ?= python3

.PHONY: check integration guardrails package

check:
	$(PYTHON) scripts/check.py --no-mutate

integration:
	$(PYTHON) scripts/integration.py

guardrails:
	$(PYTHON) scripts/verify_adr_fitness.py
	$(PYTHON) evals/run_46_guardrails_audit.py --strict

package:
	$(PYTHON) scripts/package.py
	$(PYTHON) scripts/verify_package.py

