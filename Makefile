PY ?= .venv/bin/python
DATE ?= 2026-12-27
PROFILE ?= demo

.PHONY: validate collect evaluate snapshot report diff demo clean all test metrics crosswalk report-pdf daily-dry

validate:
	$(PY) scripts/validate_catalogue.py

collect:
	$(PY) scripts/demo_collect.py --date $(DATE) --profile $(PROFILE)

evaluate:
	$(PY) -m engine.runner --date $(DATE)

snapshot:
	$(PY) -c "import json; from pathlib import Path; from engine.snapshot import write_snapshot; print(write_snapshot(json.loads(Path('results/$(DATE).json').read_text())))"

report:
	$(PY) report/build_report.py --date $(DATE)

diff:
	$(PY) report/diff_report.py --date $(DATE)

# End-to-end offline pipeline on clearly labelled fixture data.
demo:
	scripts/build_all.sh --date $(DATE) --profile demo

clean:
	scripts/build_all.sh --date $(DATE) --profile clean

all: demo

test:
	$(PY) -m pytest tests/ -q

metrics:
	$(PY) scripts/metrics.py

crosswalk:
	$(PY) scripts/render_crosswalk.py --write

# Local dry run of the daily snapshot/diff flow (fixture profile).
daily-dry: demo

# PDF export is optional: weasyprint is not a dependency. Fall back to
# opening report/out/<date>/index.html and printing to PDF from the browser.
report-pdf:
	@if $(PY) -c "import weasyprint" >/dev/null 2>&1; then \
		$(PY) -c "from weasyprint import HTML; HTML(filename='report/out/$(DATE)/index.html').write_pdf('report/out/$(DATE)/report.pdf'); print('wrote report/out/$(DATE)/report.pdf')"; \
	else \
		echo "weasyprint not installed; open report/out/$(DATE)/index.html in a browser and Print to PDF (A4 styles are included)"; \
	fi
