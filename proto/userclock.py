"""Cost of clock_gettime(CLOCK_MONOTONIC) from user space (vDSO)."""
import time

n = 200000
f = time.monotonic_ns
s = time.perf_counter_ns()
for _ in range(n):
    f()
e = time.perf_counter_ns()
s2 = time.perf_counter_ns()
for _ in range(n):
    pass
e2 = time.perf_counter_ns()
print("clock_gettime(MONOTONIC) via vDSO: %.0f ns/call, minus loop %.0f ns" % ((e - s) / n, (e2 - s2) / n))
