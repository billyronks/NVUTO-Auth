#!/bin/sh
set -eu

# Headless OpenID Foundation (OIDF) OP Conformance Suite Runner (Gate G2 / BLK-002).
# Zero-Fabrication Rule: emits honest NOT_RUN status until OIDF_STAGING_ISSUER is reachable.
if [ -z "${OIDF_STAGING_ISSUER:-}" ]; then
  echo '{"gate":"G2","suite":"OIDF-OP-Basic-PKCE","status":"NOT_RUN","blocker":"BLK-002: OIDF_STAGING_ISSUER not configured"}'
  exit 0
fi

echo "Executing OIDF conformance against staging issuer: $OIDF_STAGING_ISSUER"
exit 1

