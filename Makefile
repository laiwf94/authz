# The benchmark, published (#86). `make bench-publish` is the quarterly
# re-run: it brings every product up at its pinned version, loads the
# dataset, measures every scenario and writes bench/results and
# BENCHMARKS.md. Needs docker with compose, jq, curl and go; takes about
# an hour at the plan's 1m dataset. BENCH_FLAGS passes authzpublish flags,
# such as -size 100k -duration 10s for a trial run.

.PHONY: bench-publish bench-report bench-check

bench-publish:
	go run ./bench/cmd/authzpublish $(BENCH_FLAGS)

# Rewrites BENCHMARKS.md and the charts from the committed results.
bench-report:
	go run ./bench/cmd/authzreport -run bench/results/run.json -o BENCHMARKS.md -charts bench/results/charts

# Fails if BENCHMARKS.md or a chart is not what the committed results give.
bench-check:
	go run ./bench/cmd/authzreport -run bench/results/run.json -o BENCHMARKS.md -charts bench/results/charts -check
