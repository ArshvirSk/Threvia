SHELL := /bin/bash

# Resolve the project virtualenv so every target works without activation.
PYTHON ?= $(shell if [ -x .venv/Scripts/python.exe ]; then echo .venv/Scripts/python.exe; \
	elif [ -x .venv/bin/python ]; then echo .venv/bin/python; else echo python; fi)

SAMPLE_FRAC ?= 1.0
WINDOW_MINUTES ?= 5
TARGET_TOTAL ?= 60000

.PHONY: help setup data pipeline demo aggregate model risk pagerank recommender \
        explanations eval storage benchmarks all tests api ui clean-artifacts

help:
	@echo "THREVIA pipeline targets"
	@echo "  make setup        install Python requirements into .venv"
	@echo "  make data         rebuild data/raw/network_traffic.json from CICIDS2017 CSVs"
	@echo "  make pipeline     full batch path: data -> simulator -> MapReduce aggregate -> Spark ML"
	@echo "  make demo         fast dev run of the batch path (SAMPLE_FRAC=0.3)"
	@echo "  make risk         learned risk scores  -> artifacts/risk/"
	@echo "  make pagerank     MapReduce PageRank + relational-algebra jobs"
	@echo "  make recommender  ALS + content-based attack-type recommender"
	@echo "  make benchmarks   streaming/batch benchmark suite"
	@echo "  make explanations SHAP explanations -> artifacts/risk/explanations.json"
	@echo "  make eval         temporal/lead-time/incident evaluation -> artifacts/eval/"
	@echo "  make storage      backfill the Cassandra/(host,day) timeline"
	@echo "  make all          pipeline + risk + pagerank + SHAP + eval + benchmarks + tests"
	@echo "  make tests        pytest"
	@echo "  make api          Flask API on :5001"
	@echo "  make ui           Vite dev server on :5173"

setup:
	$(PYTHON) -m pip install -r requirements.txt
	cd frontend && npm install

data:
	$(PYTHON) convert_cicids.py --target-total $(TARGET_TOTAL)

aggregate:
	$(PYTHON) batch/run_mapreduce.py --sample-frac $(SAMPLE_FRAC)

model:
	$(PYTHON) batch/spark_ml.py

pipeline:
	$(PYTHON) streaming/simulator.py
	$(MAKE) aggregate model SAMPLE_FRAC=$(SAMPLE_FRAC)

demo:
	$(MAKE) pipeline SAMPLE_FRAC=0.3

risk:
	$(PYTHON) -m risk.train --sample-frac $(SAMPLE_FRAC) --window-minutes $(WINDOW_MINUTES)

pagerank:
	$(PYTHON) -m mapreduce.run_all --sample-frac $(SAMPLE_FRAC)

recommender:
	$(PYTHON) -m recommender.train --sample-frac $(SAMPLE_FRAC)

benchmarks:
	$(PYTHON) -m benchmarks.run_all

explanations:
	$(PYTHON) -m explanations.shap_explain

eval:
	$(PYTHON) -m evaluation.run_all

storage:
	$(PYTHON) -m storage.backfill_timeline

all: pipeline risk pagerank explanations eval benchmarks tests

tests:
	$(PYTHON) -m pytest

api:
	$(PYTHON) api/app.py

ui:
	cd frontend && npm run dev

clean-artifacts:
	rm -rf artifacts/risk artifacts/benchmarks artifacts/pagerank artifacts/relational artifacts/recommender artifacts/eval
