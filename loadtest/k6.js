// TestBench load test (Step 14). Run against a throwaway instance:
//   1. Start the app (sqlite or postgres) with a high rate limit:
//        TESTBENCH_RATE_LIMIT_PER_MIN=100000 python -m testbench.server
//      (or the FastAPI/compose stack from docs/DEPLOYMENT.md)
//   2. Create a project via the admin API and copy its ingest token.
//   3. k6 run -e BASE_URL=http://127.0.0.1:8080 -e INGEST_TOKEN=tb_ing_... loadtest/k6.js
//
// Scenarios: smoke (steady low), steady (sustained ingest), spike (burst).
// Each iteration uses a unique Idempotency-Key, so counts stay accurate even
// when k6 retries. Thresholds fail the run if p95 latency or error rate
// regresses.

import http from 'k6/http';
import { check } from 'k6';

export const options = {
  scenarios: {
    smoke: {
      executor: 'constant-vus',
      vus: 5,
      duration: '30s',
      startTime: '0s',
    },
    steady: {
      executor: 'ramping-arrival-rate',
      startRate: 10,
      timeUnit: '1s',
      preAllocatedVUs: 50,
      maxVUs: 150,
      stages: [
        { duration: '30s', target: 30 },
        { duration: '1m', target: 30 },
        { duration: '15s', target: 0 },
      ],
      startTime: '40s',
    },
    spike: {
      executor: 'ramping-arrival-rate',
      startRate: 30,
      timeUnit: '1s',
      preAllocatedVUs: 80,
      maxVUs: 250,
      stages: [
        { duration: '20s', target: 100 },
        { duration: '20s', target: 100 },
        { duration: '15s', target: 0 },
      ],
      startTime: '3m',
    },
  },
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<500'],
  },
};

const BASE_URL = __ENV.BASE_URL || 'http://127.0.0.1:8080';
const TOKEN = __ENV.INGEST_TOKEN || '';
const SLUG = __ENV.PROJECT_SLUG || SLUG;

export default function () {
  const unique = `${__VU}-${__ITER}-${Date.now()}`;
  const feedback = http.post(
    `${BASE_URL}/v1/feedback`,
    JSON.stringify({
      project_slug: SLUG,
      satisfaction: 5,
      no_issues: true,
      liked: true,
      comment: `loadtest ${unique}`,
      app_version: SLUG,
    }),
    {
      headers: {
        'Content-Type': 'application/json',
        'X-Ingest-Token': TOKEN,
        'Idempotency-Key': `fb-${unique}`,
      },
    },
  );
  check(feedback, { 'feedback 201': (r) => r.status === 201 });

  const error = http.post(
    `${BASE_URL}/v1/errors`,
    JSON.stringify({
      project_slug: SLUG,
      error_code: 'load-burst',
      message: `synthetic burst error ${unique}`,
      severity: 'medium',
      app_version: SLUG,
    }),
    {
      headers: {
        'Content-Type': 'application/json',
        'X-Ingest-Token': TOKEN,
        'Idempotency-Key': `err-${unique}`,
      },
    },
  );
  check(error, { 'error 201': (r) => r.status === 201 });

  const summary = http.get(`${BASE_URL}/v1/projects/${SLUG}/summary`);
  check(summary, { 'summary 200': (r) => r.status === 200 });
}
