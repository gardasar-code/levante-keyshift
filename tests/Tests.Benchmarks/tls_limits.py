#!/usr/bin/env python3
"""Compares strict TLS with the usual one in the output of tls-load.sh and fails when a limit is exceeded.

Machines differ in speed, so time and CPU are compared only with the usual TLS on the same machine.
The limits come from 12 runners of GitHub (docs/development/performance.md) and are above the worst of their results.
Usage: tls_limits.py <file>
"""
import re
import statistics
import sys
from collections import defaultdict

COLUMNS = ("rate", "p50", "p95", "p99", "cpu", "allocated", "connections")

# Median of the passes of strict TLS divided by the same of the usual one.
RATIO_LIMITS = {
    "p50/http1": 1.25, "p99/http1": 2.1, "cpu/http1": 2.0,
    "p50/http2": 1.25, "p99/http2": 4.0, "cpu/http2": 2.75,
}
# KiB per write. A new connection includes the creation of the provider.
ALLOCATED_LIMITS = {"pooled": 11.5, "new": 485}
# Open connections by the number of threads. The pool may open a few more than there are threads.
CONNECTIONS_LIMITS = {("pooled", 1): 2, ("pooled", 16): 24, ("pooled", 64): 64, ("new", 1): 0}


def read(path):
    """Returns {(transport, framework, writes, threads): {column: [value of each pass]}}."""
    samples = defaultdict(lambda: defaultdict(list))
    framework = transport = None
    with open(path, encoding="utf-8") as lines:
        for line in lines:
            if match := re.match(r"## Pass \d+, (\S+)", line):
                framework, transport = match[1], None
            elif match := re.match(r"(\w+), HTTP/2 switch: (\w+)", line):
                strict = match[1] != "SystemDefault"
                transport = "strict" if strict else "http1" if match[2] == "0" else "http2"
            elif match := re.match(r"\| (pooled|new) connection \| (\d+) \|(.+)\|$", line.strip()):
                values = [float(x) for x in match[3].split("|")]
                if len(values) != len(COLUMNS):
                    sys.exit(f"Unexpected columns: {line}")
                for column, value in zip(COLUMNS, values):
                    samples[transport, framework, match[1], int(match[2])][column].append(value)
    return samples


def compare(samples):
    """Yields (framework, writes, threads, metric, value) with the median of the passes."""
    for (transport, framework, writes, threads), columns in sorted(samples.items()):
        if transport != "strict":
            continue

        def median(name, column):
            return statistics.median(samples[name, framework, writes, threads][column])

        for usual in ("http1", "http2"):
            for column in ("p50", "p99", "cpu"):
                yield framework, writes, threads, f"{column}/{usual}", median("strict", column) / median(usual, column)
        yield framework, writes, threads, "allocated", median("strict", "allocated")
        yield framework, writes, threads, "connections", max(columns["connections"])


def get_limit(writes, threads, metric):
    if metric == "allocated":
        return ALLOCATED_LIMITS[writes]
    if metric == "connections":
        return CONNECTIONS_LIMITS[writes, threads]
    return RATIO_LIMITS[metric]


def main(path):
    rows = list(compare(read(path)))
    # Two frameworks, four kinds of load, eight metrics: a part of the results must not pass for all of them.
    if len(rows) != 2 * 4 * 8:
        sys.exit(f"Incomplete results: {len(rows)} values.")
    exceeded = 0
    print("| Framework | Writes | Threads | Metric | Value | Limit | |")
    print("|---|---|---:|---|---:|---:|---|")
    for framework, writes, threads, metric, value in rows:
        limit = get_limit(writes, threads, metric)
        exceeded += value > limit
        print(f"| {framework} | {writes} | {threads} | {metric} | {value:.2f} | {limit} | {'EXCEEDED' if value > limit else ''} |")
    if exceeded:
        sys.exit(f"Limits exceeded: {exceeded}.")


if __name__ == "__main__":
    main(sys.argv[1])
