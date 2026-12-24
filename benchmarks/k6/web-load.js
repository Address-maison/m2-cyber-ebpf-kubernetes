import http from 'k6/http';

const TARGET = __ENV.TARGET || 'http://web.demo.svc.cluster.local';
const RATE = Number(__ENV.RATE || 200);
const MEASURE_S = 60;

export const options = {
  summaryTrendStats: ['avg', 'med', 'p(95)', 'p(99)', 'max'],
  scenarios: {
    warmup: {
      executor: 'constant-arrival-rate',
      rate: RATE, timeUnit: '1s', duration: '15s',
      preAllocatedVUs: 50, maxVUs: 200,
    },
    measure: {
      executor: 'constant-arrival-rate',
      rate: RATE, timeUnit: '1s', duration: MEASURE_S + 's', startTime: '15s',
      preAllocatedVUs: 50, maxVUs: 200,
    },
  },
  thresholds: {
    'http_req_duration{scenario:measure}': ['max>=0'],
    'http_req_failed{scenario:measure}': ['rate>=0'],
    'http_reqs{scenario:measure}': ['count>=0'],
    'dropped_iterations{scenario:measure}': ['count>=0'],
  },
};

export default function () {
  http.get(TARGET);
}

export function handleSummary(data) {
  const m = data.metrics;
  const d = m['http_req_duration{scenario:measure}'].values;
  const reqs = m['http_reqs{scenario:measure}'].values.count;
  const dropMeasure = m['dropped_iterations{scenario:measure}'];
  const dropTotal = m['dropped_iterations'];
  const out = {
    rate_target: RATE,
    reqs: reqs,
    reqs_per_s: reqs / MEASURE_S,
    failed_rate: m['http_req_failed{scenario:measure}'].values.rate,
    dropped_measure: dropMeasure ? dropMeasure.values.count : 0,
    dropped_total: dropTotal ? dropTotal.values.count : 0,
    lat_avg_ms: d.avg,
    lat_med_ms: d.med,
    lat_p95_ms: d['p(95)'],
    lat_p99_ms: d['p(99)'],
    lat_max_ms: d.max,
  };
  return { stdout: '\nRESULT_JSON_START\n' + JSON.stringify(out) + '\nRESULT_JSON_END\n' };
}
