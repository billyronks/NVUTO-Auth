import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

const root = path.resolve(import.meta.dirname, "..", "..");
const jsCode = fs.readFileSync(path.join(root, "internal", "service", "account.js"), "utf8");

// Guard: account.js must never mention localStorage, sessionStorage, or document.cookie.
for (const forbidden of ["localStorage", "sessionStorage", "document.cookie"]) {
  assert.equal(jsCode.includes(forbidden), false, `forbidden browser storage ${forbidden} found in account.js`);
}

const listeners = new Map();
const elements = new Map();
function makeEl() {
  return {
    value: "",
    textContent: "",
    addEventListener(ev, fn) {
      if (ev === "click") listeners.set(this.id, fn);
    },
  };
}
const formFields = new Map();
const form = {
  elements: {
    namedItem(name) {
      if (!formFields.has(name)) formFields.set(name, { value: "" });
      return formFields.get(name);
    },
  },
};

let refreshCalls = 0;
let meCalls = 0;
let simulate503 = false;

const context = vm.createContext({
  URLSearchParams,
  Error,
  JSON,
  encodeURIComponent,
  location: { hash: "", pathname: "/account" },
  history: { replaceState() {} },
  localStorage: new Proxy({}, { get() { throw new Error("localStorage trap tripped"); } }),
  sessionStorage: new Proxy({}, { get() { throw new Error("sessionStorage trap tripped"); } }),
  document: {
    querySelector(sel) {
      if (sel === "form") return form;
      const id = sel.replace(/^#/, "");
      if (!elements.has(id)) elements.set(id, { ...makeEl(), id });
      return elements.get(id);
    },
  },
  fetch: async (url, opts) => {
    if (url.endsWith("/login")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ data: { access_token: "stale_access", refresh_token: "initial_refresh" } }),
      };
    }
    if (url.endsWith("/refresh")) {
      refreshCalls += 1;
      await new Promise((r) => setTimeout(r, 25));
      return {
        ok: true,
        status: 200,
        json: async () => ({ data: { access_token: "fresh_access", refresh_token: "rotated_refresh" } }),
      };
    }
    if (url.endsWith("/me")) {
      meCalls += 1;
      if (simulate503) {
        return { ok: false, status: 503, json: async () => ({ error: "service_unavailable" }) };
      }
      if (opts.headers.Authorization === "Bearer stale_access") {
        return { ok: false, status: 401, json: async () => ({ error: "invalid_credentials" }) };
      }
      assert.equal(opts.headers.Authorization, "Bearer fresh_access");
      return { ok: true, status: 200, json: async () => ({ data: { id: "u1", email: "a@example.test" } }) };
    }
    throw new Error("unexpected fetch " + url);
  },
});

vm.runInContext(jsCode, context);

// 1. Seed initial tokens via login click.
formFields.set("tenant", { value: "workspace" });
formFields.set("email", { value: "a@example.test" });
formFields.set("password", { value: "valid-passphrase-15" });
await listeners.get("login")();

// 2. Fire 5 concurrent /me requests with expired access token -> MUST execute exactly 1 /refresh!
await Promise.all([
  listeners.get("me")(),
  listeners.get("me")(),
  listeners.get("me")(),
  listeners.get("me")(),
  listeners.get("me")(),
]);
assert.equal(refreshCalls, 1, `CONTRA-004 single-flight mutex failed: expected 1 refresh call, got ${refreshCalls}`);
assert.equal(meCalls, 10, "expected 5 initial 401 /me calls + 5 retried 200 /me calls");

// 3. Simulate upstream 503 -> MUST NOT trigger /refresh or wipe fresh_access!
simulate503 = true;
await listeners.get("me")();
assert.equal(refreshCalls, 1, "503 outage must not trigger token refresh");
assert.match(elements.get("status").textContent, /503/);
simulate503 = false;
await listeners.get("me")();
assert.equal(refreshCalls, 1, "session token must survive transient 503 without extra refresh");
console.log("CONTRA-004 single-flight refresh mutex, 503 preservation, and zero-storage checks passed.");
