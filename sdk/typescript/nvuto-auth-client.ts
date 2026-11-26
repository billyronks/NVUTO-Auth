// Code generated from openapi.json by scripts/generate_ts_sdk.py; DO NOT EDIT.
export class NVUTOAuthError extends Error {
  constructor(public readonly code: string, public readonly status: number) {
    super(code);
  }
  get isTransientUnavailable(): boolean { return this.status === 503 || this.status === 429; }
}

export interface SessionTokens { access_token: string; refresh_token: string; expires_in: number; session_id: string; }

export class NVUTOAuthClient {
  private accessToken = '';
  private refreshToken = '';
  private refreshInFlight: Promise<SessionTokens> | null = null;
  constructor(private readonly baseUrl: string) {}

  setTokens(access: string, refresh: string): void { this.accessToken = access; this.refreshToken = refresh; }
  clearTokens(): void { this.accessToken = ''; this.refreshToken = ''; this.refreshInFlight = null; }

  async request<T = unknown>(method: string, path: string, body?: Record<string, unknown>, allowRefresh = true): Promise<T> {
    const res = await fetch(this.baseUrl.replace(/\/$/, '') + path, {
      method,
      credentials: 'omit',
      headers: { 'Content-Type': 'application/json', ...(this.accessToken ? { Authorization: `Bearer ${this.accessToken}` } : {}) },
      ...(method === 'GET' ? {} : { body: JSON.stringify(body ?? {}) }),
    });
    const payload = await res.json();
    if (res.status === 401 && allowRefresh && this.refreshToken && path !== '/api/v1/auth/refresh') {
      await this.refreshSingleFlight();
      return this.request<T>(method, path, body, false);
    }
    if (!res.ok) throw new NVUTOAuthError(payload?.error ?? 'request_failed', res.status);
    return payload.data as T;
  }

  private async refreshSingleFlight(): Promise<SessionTokens> {
    if (!this.refreshInFlight) {
      const rt = this.refreshToken;
      this.refreshInFlight = this.request<SessionTokens>('POST', '/api/v1/auth/refresh', { refresh_token: rt }, false)
        .then((s) => { this.setTokens(s.access_token, s.refresh_token); return s; })
        .catch((e) => { if (e instanceof NVUTOAuthError && e.status === 401) this.clearTokens(); throw e; })
        .finally(() => { this.refreshInFlight = null; });
    }
    return this.refreshInFlight;
  }

  static readonly OPERATIONS = [
    { method: 'POST', path: '/api/v1/auth/admin/mfa-reset', operationId: 'post_admin_mfa_reset' },
    { method: 'POST', path: '/api/v1/auth/admin/user-state', operationId: 'post_admin_user_state' },
    { method: 'POST', path: '/api/v1/auth/change-password', operationId: 'post_change_password' },
    { method: 'POST', path: '/api/v1/auth/forgot-password', operationId: 'post_forgot_password' },
    { method: 'POST', path: '/api/v1/auth/invitations', operationId: 'post_invitations' },
    { method: 'POST', path: '/api/v1/auth/invitations/accept', operationId: 'post_invitations_accept' },
    { method: 'DELETE', path: '/api/v1/auth/invitations/{id}', operationId: 'delete_invitations_id' },
    { method: 'POST', path: '/api/v1/auth/invitations/{id}/resend', operationId: 'post_invitations_id_resend' },
    { method: 'POST', path: '/api/v1/auth/login', operationId: 'post_login' },
    { method: 'POST', path: '/api/v1/auth/logout', operationId: 'post_logout' },
    { method: 'GET', path: '/api/v1/auth/me', operationId: 'get_me' },
    { method: 'POST', path: '/api/v1/auth/mfa/confirm', operationId: 'post_mfa_confirm' },
    { method: 'POST', path: '/api/v1/auth/mfa/disable', operationId: 'post_mfa_disable' },
    { method: 'POST', path: '/api/v1/auth/mfa/setup', operationId: 'post_mfa_setup' },
    { method: 'POST', path: '/api/v1/auth/mfa/verify', operationId: 'post_mfa_verify' },
    { method: 'POST', path: '/api/v1/auth/refresh', operationId: 'post_refresh' },
    { method: 'POST', path: '/api/v1/auth/register', operationId: 'post_register' },
    { method: 'POST', path: '/api/v1/auth/resend-verification', operationId: 'post_resend_verification' },
    { method: 'POST', path: '/api/v1/auth/reset-password', operationId: 'post_reset_password' },
    { method: 'GET', path: '/api/v1/auth/sessions', operationId: 'get_sessions' },
    { method: 'POST', path: '/api/v1/auth/sessions/revoke-others', operationId: 'post_sessions_revoke_others' },
    { method: 'DELETE', path: '/api/v1/auth/sessions/{id}', operationId: 'delete_sessions_id' },
    { method: 'POST', path: '/api/v1/auth/step-up', operationId: 'post_step_up' },
    { method: 'POST', path: '/api/v1/auth/verify-email', operationId: 'post_verify_email' },
  ] as const;
}
