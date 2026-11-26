Feature: NVUTO-Auth Core & Enterprise Identity Journeys

  Scenario: Signup and email verification transition
    Given an unregistered principal in workspace "tenant-alpha"
    When the principal completes registration and verifies email possession
    Then the journey state becomes "verified_active"

  Scenario: Refresh token reuse revokes entire session family
    Given an authenticated session family for principal "user-1"
    When a consumed refresh token is replayed
    Then the session family transitions to "session_family_revoked" and further refresh is denied

  Scenario: Step-up requires enrolled MFA factor within 5-minute window
    Given an MFA-enrolled principal on active session "sess-1"
    When a password-only step-up attempt omits the second factor
    Then step-up binding validation fails closed

  Scenario: WebAuthn passkey ceremony blocks cross-origin phishing and replay
    Given a fresh passkey challenge bound to origin "https://auth.example.test"
    When an assertion arrives from phishing origin "https://evil.example"
    Then the passkey ceremony fails closed and burns the challenge

  Scenario: Cross-tenant horizontal IDOR rejected before PDP
    Given an authenticated owner in tenant "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    When the owner requests mutate access in sibling tenant "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    Then resource authorization fails closed with cross-tenant denial

  Scenario: SCIM deprovisioning saga recovers idempotently across planes
    Given a multi-plane revocation command with version 7
    When a stale replay with version 6 arrives afterward
    Then the saga coordinator rejects the stale version fail-closed

