import http from "k6/http";
import { check } from "k6";

export const options = {
  vus: 4,
  iterations: 20,
  thresholds: {
    http_req_failed: ["rate==0"],
    http_req_duration: ["p(95)<500"],
  },
};

export default function () {
  const base = __ENV.NVUTO_BASE_URL || "http://127.0.0.1:8081";
  const res = http.get(`${base}/health`);
  check(res, { "health 200": (r) => r.status === 200 });
}

