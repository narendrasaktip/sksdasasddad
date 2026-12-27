#!/usr/bin/env bash
# Deterministic local regression bench: no Docker, no LLM, no network.
# Prints METRIC lines for WAF classifier, Strategist, task outcome and JS contract.
set -euo pipefail
cd "$(dirname "$0")/../.."
go test ./agent -run 'TestRegressionBench' -count=1 -v | grep -E 'METRIC|PASS|FAIL|ok '
go test ./server -run 'TestRegressionBench' -count=1 -v | grep -E 'METRIC|PASS|FAIL|ok '
