"""Generate typed TypeScript SDK client from openapi.json with single-flight refresh mutex and 401 vs 503 classification."""
import json
import pathlib
import sys


def generate(root: pathlib.Path) -> str:
    spec = json.loads((root / "openapi.json").read_text(encoding="utf-8"))
    ops = []
    for path, methods in sorted(spec["paths"].items()):
        if not path.startswith("/api/v1/auth/"):
            continue
        for method, meta in sorted(methods.items()):
            ops.append((method.upper(), path, meta["operationId"]))

    lines = [
        "// Code generated from openapi.json by scripts/generate_ts_sdk.py; DO NOT EDIT.",
        "export class NVUTOAuthError extends Error {",
        "  constructor(public readonly code: string, public readonly status: number) {",
        "    super(code);",
        "  }",
        "  get isTransientUnavailable(): boolean { return this.status === 503 || this.status === 429; }",
        "}",
        "",
        "export interface SessionTokens { access_token: string; refresh_token: string; expires_in: number; session_id: string; }",
        "",
        "export class NVUTOAuthClient {",
        "  private accessToken = '';",
        "  private refreshToken = '';",
        "  private refreshInFlight: Promise<SessionTokens> | null = null;",
        "  constructor(private readonly baseUrl: string) {}",
        "",
        "  setTokens(access: string, refresh: string): void { this.accessToken = access; this.refreshToken = refresh; }",
        "  clearTokens(): void { this.accessToken = ''; this.refreshToken = ''; this.refreshInFlight = null; }",
        "",
        "  async request<T = unknown>(method: string, path: string, body?: Record<string, unknown>, allowRefresh = true): Promise<T> {",
        "    const res = await fetch(this.baseUrl.replace(/\\/$/, '') + path, {",
        "      method,",
        "      credentials: 'omit',",
        "      headers: { 'Content-Type': 'application/json', ...(this.accessToken ? { Authorization: `Bearer ${this.accessToken}` } : {}) },",
        "      ...(method === 'GET' ? {} : { body: JSON.stringify(body ?? {}) }),",
        "    });",
        "    const payload = await res.json();",
        "    if (res.status === 401 && allowRefresh && this.refreshToken && path !== '/api/v1/auth/refresh') {",
        "      await this.refreshSingleFlight();",
        "      return this.request<T>(method, path, body, false);",
        "    }",
        "    if (!res.ok) throw new NVUTOAuthError(payload?.error ?? 'request_failed', res.status);",
        "    return payload.data as T;",
        "  }",
        "",
        "  private async refreshSingleFlight(): Promise<SessionTokens> {",
        "    if (!this.refreshInFlight) {",
        "      const rt = this.refreshToken;",
        "      this.refreshInFlight = this.request<SessionTokens>('POST', '/api/v1/auth/refresh', { refresh_token: rt }, false)",
        "        .then((s) => { this.setTokens(s.access_token, s.refresh_token); return s; })",
        "        .catch((e) => { if (e instanceof NVUTOAuthError && e.status === 401) this.clearTokens(); throw e; })",
        "        .finally(() => { this.refreshInFlight = null; });",
        "    }",
        "    return this.refreshInFlight;",
        "  }",
        "",
        "  static readonly OPERATIONS = [",
    ]
    for method, path, op_id in ops:
        lines.append(f"    {{ method: '{method}', path: '{path}', operationId: '{op_id}' }},")
    lines.append("  ] as const;")
    lines.append("}")
    return "\n".join(lines) + "\n"


def main() -> int:
    root = pathlib.Path(__file__).resolve().parents[1]
    out = root / "sdk" / "typescript" / "nvuto-auth-client.ts"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(generate(root), encoding="utf-8", newline="\n")
    print("Generated TypeScript SDK:", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
