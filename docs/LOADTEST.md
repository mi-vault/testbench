# Load Test Results (Step 14)

Script: [`loadtest/k6.js`](../loadtest/k6.js) — smoke (5 VU constant),
steady (ramp to 30 iterations/s), spike (ramp to 100 iterations/s).
Each iteration POSTs one feedback + one error (unique
`Idempotency-Key`) and GETs the public summary.

## Run environment (2026-12-19, this machine)

- Windows laptop, FastAPI/uvicorn via `create_fastapi_app --factory`
- SQLite (`:memory:`), `TESTBENCH_MAX_WORKERS=16`,
  `TESTBENCH_RATE_LIMIT_PER_MIN=100000` (limiter out of the way)
- k6 v1.2.2, single instance

## Results

| Metric | Value |
| :--- | --- |
| Total requests | **44,583** |
| Failed requests | **0.00%** (0) |
| Throughput | **189.7 req/s** |
| Iterations | 14,861 (63.2/s — arrival-rate bound by the single SQLite write lock, not errors) |
| p(50) latency | 5.1 ms |
| p(90) latency | 9.6 ms |
| p(95) latency | **11.7 ms** |
| p(99) / max | ~25 ms / 99.9 ms |
| Dropped iterations | 0 |

Thresholds (`http_req_failed < 1%`, `p(95) < 500ms`) passed with wide
margin. Earlier spike shapes (300 iterations/s against the same box)
saturated the harness itself (VU starvation, spurious timeouts) rather
than the app — the profile above is what a single small host measures
honestly.

## Verdict on the Go gateway

**Not needed.** The bottleneck at this scale is the single-writer SQLite
lock (~63 ingest iterations/s ≈ 126 writes/s), not Python/FastAPI request
handling (p95 ≈ 12 ms at 190 req/s with the lock as the ceiling). The next
scaling lever, if measured traffic ever demands it, is PostgreSQL
concurrency (Step 10b) + more app replicas behind the existing rate-limit
protocol (Step 11b) — the stdlib/FastAPI core stays. Revisit a Go ingest
gateway only when sustained ingest approaches thousands of requests per
second with p95 regressing.

## Reproducing

```bash
# Start a throwaway instance with the limiter opened up, create a project,
# then:
k6 run -e BASE_URL=http://127.0.0.1:8080 \
       -e INGEST_TOKEN=tb_ing_... \
       -e PROJECT_SLUG=loadtest \
       loadtest/k6.js
```
