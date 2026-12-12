"""Backend configuration (pydantic-settings, loaded from backend/.env)."""

from __future__ import annotations

import logging
import math
from functools import lru_cache

from pydantic import AliasChoices, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # `validate_by_name=True` because one field carries a `validation_alias`
    # (`judge_fail_closed`, which reads JUDGE_FAIL_CLOSED / GEMINI_FAIL_CLOSED):
    # without it, `Settings(judge_fail_closed=True)` is silently DROPPED by
    # `extra="ignore"` and the switch reads False — a test that configured
    # fail-closed by field name would assert fail-open believing otherwise (#350).
    #
    # `hide_input_in_errors=True` (#417): every refusal in `_require_secure_prod`
    # is a ValidationError, and pydantic prints the tail of the settings it was
    # given beside the message. Measured: the last twenty-odd characters of
    # whichever secret was read last, API_KEY_PEPPER included. A refusal during
    # a pepper rotation — two peppers set — must not write either to the log.
    model_config = SettingsConfigDict(env_file=".env", extra="ignore",
                                      validate_by_name=True,
                                      hide_input_in_errors=True)

    # Deployment environment. "prod" makes insecure secret defaults fail fast at
    # startup (so a real deploy can never silently run on the dev session secret).
    foxy_env: str = "dev"
    database_url: str = "postgresql+psycopg://foxy:foxy@localhost:5432/foxy"
    # Where avatar PNGs live (P6c). The FIRST prod state in this product that is
    # not in Postgres, so it needs its own volume and its own line in backup.sh —
    # a database dump alone stopped being a complete backup when this landed.
    avatar_dir: str = "/data/avatars"
    # Confined, NOLOGIN/NOBYPASSRLS role the app assumes (via `SET LOCAL ROLE`) for
    # every org-scoped transaction, so the existing FORCE RLS policies actually
    # filter rows instead of being bypassed by the superuser connection (5B.2).
    # Empty string disables the role switch (e.g. a DB where the role is absent).
    db_app_role: str = "foxy_app"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"   # current free-tier model; retired 1.5-pro rejects AQ-prefixed keys
    gemini_timeout: float = 12.0
    # Optional OpenAI Responses API judge. Blank key disables this provider.
    # Use gpt-5.6 for the production API or chat-latest when the ChatGPT alias
    # is specifically required by the deployment.
    openai_api_key: str = ""
    openai_model: str = "gpt-5.6"
    openai_timeout: float = 12.0
    # Optional Qwen (Alibaba Cloud) judge, over the OpenAI-compatible
    # /chat/completions endpoint. Blank key disables this provider, exactly as
    # above. The BASE URL is a setting rather than a constant because the
    # international and mainland endpoints differ, and a deployment must be able
    # to move between them without a code change.
    #
    # ⚠ QWEN MODEL IDS TURN OVER IN DAYS (qwen-plus, qwen3.5-plus,
    # qwen3.7-max-preview ...). This default decides what a tenant with no pin
    # grades on, so it lives here, in the operator's hands, and
    # judge_routing.default_model() is the only thing that reads it. Nothing
    # hardcodes a model id.
    qwen_api_key: str = ""
    qwen_model: str = "qwen-plus"
    qwen_timeout: float = 12.0
    qwen_base_url: str = "https://dashscope-intl.aliyuncs.com/compatible-mode/v1"
    # Fernet key (urlsafe-base64, 32 bytes) that encrypts customer-supplied BYOK
    # provider keys at rest. Empty = BYOK unavailable on this deployment; every
    # store/read of a tenant key then fails closed rather than touching plaintext.
    # SecretStr so the master KEK is masked in repr()/model_dump() and never
    # captured by an error reporter that dumps Settings. Unwrap only at point of
    # use (crypto_secrets._load_keys via .get_secret_value()).
    provider_key_encryption_key: SecretStr = SecretStr("")
    # ── #326 · When the judge is unreachable: False = fail-open (write row, no
    #    breach), True = fail-closed (flag for human review). The chain row is
    #    always written. ──
    #
    # ⚠ NAMED `judge_` BECAUSE IT WAS NEVER GEMINI'S. All three providers read
    # it — gemini.py, openai_judge.py and qwen_judge.py each gate `_fallback` on
    # this one value — so a deployment reading `GEMINI_FAIL_CLOSED` in an env
    # file had no way to know it also decided what OpenAI and Qwen do when they
    # cannot be reached.
    #
    # `GEMINI_FAIL_CLOSED` stays accepted as a validation alias so a host that
    # exports the old name, or carries it in backend/.env, keeps the behaviour it
    # had. `JUDGE_FAIL_CLOSED` wins where both are set. The compose files pass
    # only the new name (resolving the old one through a shell default), because
    # until this phase NO compose `environment:` block named either — the switch
    # existed in config.py and in backend/.env.example and could not be turned on
    # in any containerised deployment at all.
    #
    # ⚠ THE DEFAULT DOES NOT MOVE. Every deployment to date has run fail-open;
    # this phase makes the switch reachable, not flipped.
    #
    # ⚠ WHAT IT DOES (#326 second half, owner decision 2026-09-20, option A): when
    # no AI judge could grade an event, the deterministic rules grade is kept but
    # lifted to at least `human_review` with `policy_breach=True` and
    # `fail_closed=True` on the stored verdict — flagged for a human, never
    # lowered, never refused. The one place that reads this on the grading path
    # is `worker._fail_closed`; the providers' own `_fallback` branch under it is
    # dead code and stays so. Spec and semantics table:
    # foxy-extras/plans/judge-fail-closed.md.
    judge_fail_closed: bool = Field(
        default=False,
        validation_alias=AliasChoices("JUDGE_FAIL_CLOSED", "GEMINI_FAIL_CLOSED"),
    )
    # Stripe billing integration
    stripe_secret_key: str = ""
    stripe_webhook_secret: str = ""
    # Stripe Checkout price IDs per paid plan — self-serve onboarding (6A).
    stripe_price_pro: str = ""
    stripe_price_max: str = ""
    stripe_price_companion: str = ""
    stripe_price_guardian: str = ""    # one-time (lifetime) — Checkout mode=payment
    # ── Paddle (M2). Empty by default, so every Paddle path answers 503 exactly
    #    as the Stripe paths do today: a half-configured deployment must not
    #    offer a purchase it cannot finish. `paddle_api_key` is the single switch
    #    that turns the Paddle branch on. ──
    paddle_api_key: str = ""           # sandbox keys are prefixed `sdbx_`
    paddle_webhook_secret: str = ""    # notification destination secret, `pdl_ntfset_…`
    paddle_env: str = "sandbox"        # sandbox | live — selects the API host
    # L49 · each price setting is a COMMA LIST of `pri_` ids: the FIRST is the one sold, EVERY id is recognised by
    # `paddle.plan_from`, so a retired price keeps its subscribers on their tier (deploy/.env.example has the recipe).
    paddle_price_pro: str = ""         # pri_… monthly
    paddle_price_max: str = ""         # pri_… monthly
    paddle_price_pro_yearly: str = ""  # pri_… yearly, at two months free (O3)
    paddle_price_max_yearly: str = ""  # pri_… yearly
    # L49 · A (O4) · while `paddle_env` is not `live`, only these workspaces (comma-separated ids) can open a Paddle
    # checkout; everyone else is answered as an unconfigured deployment is. Empty in sandbox: nobody can buy. Ignored
    # in `live`. It exists so the owner can test the sandbox on production without opening it to every workspace.
    paddle_sandbox_orgs: str = ""
    # How far a Paddle-Signature timestamp may be from our clock. Paddle's own
    # SDKs default to 5 seconds; that is far too tight for a self-hosted VM whose
    # clock nobody is watching — a few seconds of drift would silently reject
    # every webhook and stop billing dead, with a valid signature. 300s matches
    # Stripe's long-standing default. The replay window is defence in depth, not
    # the idempotency control: `payment_events.provider_event_id` is UNIQUE, so a
    # replay inside the window is already a no-op.
    paddle_signature_tolerance_seconds: int = 300
    # #550 · NO CAPTCHA, AND NO SETTING FOR ONE. reCAPTCHA (v3, not v2: register #13) left book-a-demo.html on
    # 2026-08-13 to make the Cookie Policy true, and `RECAPTCHA_SECRET_KEY` stayed behind: set, it refused every demo
    # request, because the page sends no token. The setting is gone with the check; a line left in a deployed `.env`
    # is ignored (`extra="ignore"` above). If bot volume ever needs real protection, prefer something that does not
    # profile every visitor, and update the Cookie Policy in the same change.
    # Google SSO — the OAuth 2.0 Web Client ID (public). Empty = "Sign in with
    # Google" disabled (POST /v1/auth/google returns 503). No client secret needed:
    # we only verify Google ID tokens, whose audience must equal this client id.
    google_oauth_client_id: str = ""
    # Human session auth (dashboard login) — signs the CUSTOMER session cookie.
    # MUST be overridden with a strong random value in production (SESSION_SECRET).
    session_secret: str = "dev-insecure-session-secret-change-me"
    session_max_age: int = 60 * 60 * 12          # default (non-remember) session lifetime (12h)
    # Cookie max-age ceiling. remember-me sessions live this long (30d); the cookie is minted at this
    # ceiling and the per-session `user_sessions.expires_at` is the authoritative gate (12h vs 30d).
    session_remember_max_age: int = 60 * 60 * 24 * 30   # 30 days
    # Platform-STAFF session (admin site "site 3") — a SEPARATE cookie signed with a
    # DISTINCT secret so a customer cookie can never satisfy a staff route, and
    # vice-versa. Required (and must differ from session_secret) in prod.
    staff_session_secret: str = "dev-insecure-staff-session-secret-change-me"
    staff_session_max_age: int = 60 * 60 * 2     # staff cookie lifetime (2h — shorter)
    # Scope the staff cookie to the admin host ONLY (e.g. "admin.foxyaudit.com") so it
    # is NEVER sent to the customer app origin. Empty = host-only (dev/localhost).
    staff_cookie_domain: str = ""
    # Server-side pepper mixed into the API-key HMAC (Phase 3 A2). Required in prod.
    # Also used to HMAC-hash IPs / user-agents in traffic_events (never stored raw).
    api_key_pepper: str = ""
    # #417 (IR-12) · ONE previous API-key pepper, set only while a rotation is
    # open. A key still hashed under it authenticates, and `require_org`
    # re-hashes it under API_KEY_PEPPER on use. One value, never a list: rotate,
    # wait, retire, and only then rotate again — `python -m app.pepper_status`
    # says when nothing is left on it (deploy/SECRET_ROTATION_RUNBOOK.md).
    # Named `_pepper` on purpose: test_deploy_env_passthrough then requires it
    # in every app container and in deploy/.env.example.
    previous_api_key_pepper: str = ""
    # #361 · the pepper under the new-device fingerprint (known_devices):
    # sha256(pepper ‖ ua_family ‖ ip_class). Its own secret so it can rotate apart
    # from the API-key pepper (rotating THIS forgets every known device — each
    # browser's next sign-in sends one "New sign-in" alert, then it is known
    # again; deploy/SECRET_ROTATION_RUNBOOK.md). Falls back to API_KEY_PEPPER with a
    # warning logged once at startup by `_require_secure_prod` below — every
    # service builds a Settings, so both the API and the worker say it — when
    # unset; passed to both app services of all three compose files — an
    # unlisted variable never reaches a container (the #326 lesson,
    # test_deploy_env_passthrough).
    device_pepper: str = ""
    # Time-limited, no-card evaluation access. Keep JUDGE_OFFER_CODE only in the
    # deployment secret store; a blank code disables redemption entirely.
    judge_offer_code: str = ""
    judge_offer_id: str = "judge-evaluation"
    judge_offer_credits: int = 2000
    judge_offer_days: int = 30
    judge_offer_max_redemptions: int = 25
    # Public-chain anchoring (Phase 3 A1) — periodically publish each org's chain
    # head (latest audit_logs.chain_hash) to a public chain so tampering is
    # externally detectable, not just internally recomputable. Provider is
    # pluggable: 'stub' (no external chain, for dev/tests) or 'evm' (web3 ->
    # AnchorRegistry on Sepolia/any EVM).
    anchor_enabled: bool = False
    anchor_provider: str = "stub"              # stub | evm
    anchor_interval_seconds: int = 3600
    # Per-tier anchor cadence (6E) — the automatic worker sweep publishes an org's
    # chain head at most once per its plan tier's cadence (seconds). Manual "anchor
    # now" is NOT gated. Unknown/unset tiers use anchor_cadence_default. NOTE:
    # bounded by anchor_interval_seconds (the sweep frequency) — a sub-hour cadence
    # needs a shorter sweep too.
    anchor_cadence_free: int = 86400          # 24h
    anchor_cadence_pro: int = 21600           # 6h
    anchor_cadence_max: int = 3600            # 1h
    anchor_cadence_enterprise: int = 3600     # 1h
    anchor_cadence_default: int = 86400       # fallback for unknown/unset tiers
    # Product entitlements. One credit is one captured model call, not a token.
    # A zero quota means unlimited under a contract, not an unknown plan.
    trial_days: int = 7
    # P3 §4 · signup payment gate. OFF by default, and it must stay that way until
    # the owner decides otherwise: that is a business decision, not a deploy. On,
    # it asks a card only of a workspace `billing_state.card_asked` names; one
    # created before `card_gate_grandfather_before` (below), a processor
    # subscription and a staff grant are exempt, and an unset cutoff exempts every
    # workspace, so switching this on alone locks nobody out (#565).
    require_card_on_file: bool = False
    # P3 §5 · the first-run walkthrough. ON by default, unlike the gate directly
    # above, because the blast radius is the opposite shape: the worst this can
    # do is put an overlay in front of someone, and Esc — or the Skip control
    # that is visible on every step — dismisses it. A tutorial that ships dark
    # helps nobody, and §5.3 ("re-offer on next login until completed") only
    # means anything if it actually runs. So this is a kill switch, not a launch
    # gate: set FIRST_RUN_TUTORIAL_ENABLED=false and it is gone from every
    # dashboard on the next page load, no deploy required.
    first_run_tutorial_enabled: bool = True
    # ── The grandfather clause (P3 §4) ───────────────────────────────────────
    # Organisations created BEFORE this instant are permanently exempt from the
    # card gate. UNSET (the default) exempts every organisation, whenever it was
    # created — the fail-safe direction, and the thing that makes
    # `require_card_on_file` flippable at all. Without an exemption, enabling the
    # gate locks out every customer the product already has, all at once, for a
    # card none of them were ever asked for: `card_on_file` is false on every row
    # written before that column existed.
    #
    # Deliberately NOT a hardcoded ship date. A date baked in here is wrong the
    # moment it passes — an org created an hour after midnight on that date would
    # be gated, which is precisely the lockout this exists to prevent. Absence of
    # configuration means "no cutoff has been chosen", and choosing one is the
    # deliberate act of narrowing the exemption.
    #
    # Turning the gate on therefore means TWO decisions: set this to the moment
    # you enable it, then set require_card_on_file. One without the other is
    # either a no-op or an outage.
    card_gate_grandfather_before: str = ""
    # ── M4a · the manually-approved demo: no setting any more ────────────────
    # `demo_approval_required` was here (default off). The owner's P2
    # (2026-10-14, foxy-extras plans/pre-paddle-fixes.md) made the lock a rule:
    # no dashboard without payment or a staff grant, for every free workspace.
    # A switch that may only ever be on is a way to turn the rule off by
    # accident; a `DEMO_APPROVAL_REQUIRED` left in an `.env` now reaches nothing
    # (no compose file passes it, and `extra="ignore"` drops it here).
    # The rule is `billing_state.awaiting_approval`.
    # ── D1 · the subscription lock ───────────────────────────────────────────
    # ON by default, unlike the card gate directly above, because the blast
    # radius is a different shape. The card gate had to ship off because its
    # input was BAD DATA: `card_on_file` reads false for every org that predates
    # the column, so the flag would have locked out customers who had done
    # nothing wrong. `subscription_status` is not that — it is live state Stripe
    # told us about, and an org only reads `incomplete` or `past_due` because a
    # payment genuinely did not happen.
    #
    # It is still a kill switch rather than a launch gate: set
    # SUBSCRIPTION_LOCK_ENABLED=false and every subscription lock is gone on the
    # next request, no deploy required. The card gate is unaffected either way.
    subscription_lock_enabled: bool = True
    # How long a failed payment is given before the dashboard locks, measured
    # from the moment the webhook first told us (`organizations.past_due_since`).
    # Stripe retries a declined charge over days — its default schedule runs to
    # roughly a week — so locking on the first failure would lock people out
    # whose bank was about to approve the retry. An org with no recorded start
    # is never locked, whatever this is set to.
    #
    # Capture is NEVER blocked by this: evidence keeps recording while a card is
    # being fixed, because a customer cannot go back and re-create the calls
    # their agents made yesterday.
    subscription_past_due_grace_days: int = 7
    # Days of warning before a billing change. The owner asked for "3-4 days before
    # anything changes"; 4 leaves a working day of slack.
    billing_change_notice_days: int = 4
    monthly_quota_free: int = 500
    monthly_quota_companion: int = 25000       # legacy alias for pro
    monthly_quota_pro: int = 25000
    monthly_quota_max: int = 250000
    monthly_quota_guardian: int = 0           # 0 = unlimited (lifetime tier)
    monthly_quota_premium: int = 0            # 0 = unlimited by contract
    seat_limit_free: int = 2
    seat_limit_companion: int = 5
    seat_limit_pro: int = 5
    seat_limit_max: int = 20
    seat_limit_guardian: int = 20
    seat_limit_premium: int = 0               # 0 = negotiated/unlimited
    api_key_limit_free: int = 1
    api_key_limit_companion: int = 5
    api_key_limit_pro: int = 5
    api_key_limit_max: int = 20
    api_key_limit_guardian: int = 20
    api_key_limit_premium: int = 0            # 0 = negotiated/unlimited
    anchor_evm_rpc_url: str = ""
    anchor_evm_chain: str = "sepolia"
    anchor_evm_private_key: str = ""           # funded testnet key; required for 'evm'
    anchor_evm_contract: str = ""              # deployed AnchorRegistry address
    # Anchoring safety rails (7C) — keep a live EVM anchor from silently failing:
    #  * refuse to submit when the funded wallet is below this floor (wei); 0 = off.
    #  * alert (log + email alert_email) when the newest confirmed anchor is older
    #    than this many seconds (0 = off), or when an org's latest anchor is 'failed',
    #    at most once per anchor_alert_cooldown seconds.
    anchor_wallet_min_balance_wei: int = 0
    anchor_stale_alert_seconds: int = 0
    anchor_alert_cooldown: int = 3600
    # Backup-missed detection (#309, app/backup_check.py). backup_dir is the
    # directory deploy/backup.sh writes into, as the CONTAINER sees it (the prod
    # compose bind-mounts deploy/backups read-only at /backups); empty = the
    # check is off and /admin/v1/health says `unconfigured`. The newest dump
    # (foxy_<stamp>.sql.gz, plain, before #557; foxy_<stamp>.sql.gz.gpg once
    # BACKUP_ENCRYPTION_KEY seals it; app/backup_check.py says which it reads)
    # older than backup_stale_after_seconds (36 h: one missed night plus the
    # slack of a slow one), or a snapshot-latest.txt marker older than it,
    # reads `backup: stale`, degrades Overall, and pages staff once per
    # gap. The worker checks every backup_check_interval_seconds.
    backup_dir: str = ""
    backup_stale_after_seconds: int = 129600
    backup_check_interval_seconds: int = 3600
    # Per-org usage rollup + traffic-partition maintenance (worker thread, app/usage.py)
    usage_rollup_interval: int = 300
    # Per-user notification emails (worker thread, app/user_notifications.py):
    # breach alerts drained off a queue on the short tick, weekly digest +
    # key-rotation reminders swept on the long one (both date-gated and marker-
    # deduped, so extra passes are no-ops). Set enabled=false to mute all
    # per-user email without touching per-user preferences.
    user_notifications_enabled: bool = True
    user_notifications_interval: int = 3600
    breach_alert_drain_interval: int = 5
    # Durable grading queue (Postgres outbox poller — app/worker.py)
    grading_poll_interval: float = 2.0
    grading_batch_size: int = 16
    grading_max_attempts: int = 5
    grading_stuck_seconds: int = 300
    # Dead-letter alerting (5E.1): when >= threshold rows sit in
    # grading_status='failed', the worker logs a WARNING and emails alert_email
    # (empty = log only), at most once per cooldown window (seconds).
    grading_failure_alert_threshold: int = 1
    grading_failure_alert_cooldown: int = 3600
    alert_email: str = ""
    # Grading circuit-breaker (5E.2): after this many consecutive all-failed
    # batches, stop grading for `cooldown` seconds; backoff is capped at max.
    grading_breaker_threshold: int = 3
    grading_breaker_cooldown: float = 60.0
    grading_max_backoff: float = 60.0
    # In/out traffic tracking (Phase 4 #1). The middleware writes one row per request
    # OFF the hot path; disable for perf tests or to pause capture. Raw partitions
    # older than the retention window are dropped by the worker.
    traffic_tracking_enabled: bool = True
    traffic_retention_days: int = 90
    # admin_actions (staff audit trail) retention — purged by the worker's
    # maintenance pass (5D.5). Longer than traffic since it's compliance-relevant.
    # L44 · #586 · TRAP: raising it after a purge reads as a staff-chain break
    # (and refuses new anchors) until the anchors that purge saw age past the new
    # window (`admin_chain._purged_too_young`); lowering it is safe.
    admin_actions_retention_days: int = 365
    # login_events (sign-in history: the email in plaintext; since #439 / 0084 the
    # IP and user agent only as a keyed hash plus their /24-or-/48 class and browser
    # family, and since #443 / 0094 no column for the plain values at all)
    # retention — purged by the same maintenance pass. 30 days, and the number is
    # not arbitrary: it is the shortest window that still covers a credential-
    # stuffing campaign's useful life, and the smallest storage-limitation
    # exposure (GDPR Art. 5(1)(e)) for a table whose org_id is nullable — a row
    # can describe someone who never became a customer.
    # ⚠ THIS IS A PUBLISHED PROMISE, NOT JUST A DEFAULT. privacy.html §9 states
    # 30 days to the public and §4 points at it. Changing this number without
    # changing that page makes a live page false. Owner decision, 2026-09-12;
    # vault register #358.
    login_events_retention_days: int = 30
    # #361 · known_devices (the new-device fingerprint — a peppered hash, no raw IP or
    # user-agent) is purged 12 months from `last_seen` by `usage.purge_known_devices`
    # on every run_once pass. Owner decision 2026-09-20. The same number is
    # `login_history.KNOWN_DEVICE_DAYS`, the window a device counts as known;
    # a test pins the two together. ⚠ PUBLISHED: privacy.html §9 states 12
    # months and docs/compliance/record-of-processing.md B8 records it.
    known_devices_retention_days: int = 365
    # user_sessions (customer device sessions: plaintext ip + user_agent per row)
    # retention — purged by the same maintenance pass, but ⚠ THE WINDOW RUNS FROM
    # THE MOMENT THE SESSION DIED, NOT FROM created_at: a row goes when it has been
    # revoked, or its expires_at has passed, for longer than this. A live session
    # is never touched, however old — a 30-day remember-me session at day 29 must
    # survive. The owner's decision (2026-09-12) was "a short window after
    # expiry/revocation — a dead session has no reason to keep an IP"; 7 is the
    # number MAIN chose under "short" (long enough to answer "was this device
    # signed in when X happened" for a recent incident, no longer).
    # ⚠ A PUBLISHED PROMISE once privacy.html §9 states it — change both or
    # neither. Vault register #363.
    user_sessions_dead_retention_days: int = 7
    # staff_sessions (Foxy's own staff device sessions: plaintext ip + user_agent)
    # retention — the plain created_at form, purged by the same pass. 365 matches
    # admin_actions_retention_days above on purpose: a staff sign-in leaves a
    # `staff.login` row there and a session row here, and the two halves of that
    # evidence now expire on the same schedule instead of 365 days and never.
    # Owner decision, 2026-09-12; vault register #362. Internal, not published.
    staff_sessions_retention_days: int = 365
    # #449 · auth_handoff_tokens (the desktop's single-use sign-in tokens: a hash, an admin, timestamps) are
    # purged this many days after their expires_at by `usage.purge_handoff_tokens` on every run_once pass. A token
    # lives minutes, and nothing deleted one before, so the table only grew. Internal, not published.
    handoff_tokens_retention_days: int = 1
    # #23 / #24 · a soft-deleted workspace (organizations.deleted_at set by
    # POST /v1/account/delete or the staff offboard) is HARD-PURGED this many days
    # after deleted_at by `usage.purge_deleted_workspaces` on every run_once pass:
    # every row in every org_id-keyed table (the model registry's census, the same
    # one the account export's scope guard walks) except the four financial /
    # anti-abuse tables `usage.WORKSPACE_PURGE_KEEPS` names, the organizations row
    # itself, and each user's avatar PNG under avatar_dir via the worker's foxy_avatars
    # mount. Inside the window nothing is touched, so the soft delete stays
    # reversible (privacy.html §9: 30 days). Backup tarballs are not reached — they
    # roll off on backup.sh's own RETENTION_DAYS. Owner decision 2026-09-21;
    # docs/compliance/record-of-processing.md A4/§5.3.
    workspaces_purge_days: int = 30
    # L62 · Live proof's check 15 (`proof.check_site_security`): comma-separated https:// URLs, each fetched once per
    # pass with its certificate verified and no redirect followed, and judged on its served security headers and its
    # certificate's expiry. Empty: the check is `not_configured` (tests and CI set none). Production: the pages where
    # people sign in and pay (the owner's D10.1), `https://app.foxyaudit.tech/login,https://checkout.foxyaudit.tech/`.
    site_check_urls: str = ""
    # CORS — comma-separated list of allowed origins.
    # NEVER set to * in production; wildcard CORS contradicts our security USP.
    cors_origins: str = (
        "http://localhost:3000,"
        "http://localhost:5173,"
        "http://127.0.0.1:5173,"
        "http://127.0.0.1:3000"
    )
    # Admin site ("site 3") origins — a SEPARATE allow-list from the customer CORS
    # so the admin origin is never accepted on the customer /v1 API and vice-versa.
    admin_cors_origins: str = (
        "http://localhost:5174,"
        "http://127.0.0.1:5174"
    )
    # Optional IP allow-list for the admin site (comma-separated). Empty = allow all
    # (dev). In prod, restrict admin.foxyaudit.com to office/VPN ranges.
    admin_ip_allowlist: str = ""
    # Max request body size (bytes); larger POSTs are rejected with 413 (anti-DoS).
    max_request_bytes: int = 2 * 1024 * 1024
    # Transactional email via Brevo (staff MFA codes; password resets/invites in 5D).
    brevo_api_key: str = ""
    brevo_sender_email: str = "no-reply@foxyaudit.tech"
    brevo_sender_name: str = "Foxy Audit"
    # Public base URLs where the customer / staff login pages load — used to build
    # password-reset links (5D). The reset page detects ?reset_token=… on these.
    dashboard_url: str = "https://app.foxyaudit.tech/dashboard"
    admin_url: str = "https://admin.foxyaudit.tech/admin/"

    def get_cors_origins(self) -> list[str]:
        # A literal "*" is never allowed — wildcard CORS contradicts the security USP.
        return [o.strip() for o in self.cors_origins.split(",") if o.strip() and o.strip() != "*"]

    def get_admin_cors_origins(self) -> list[str]:
        return [o.strip() for o in self.admin_cors_origins.split(",")
                if o.strip() and o.strip() != "*"]

    def get_admin_ip_allowlist(self) -> list[str]:
        return [o.strip() for o in self.admin_ip_allowlist.split(",") if o.strip()]

    def anchor_cadence_for(self, plan_tier: str | None) -> int:
        """Seconds between automatic anchors for a plan tier (6E); default fallback."""
        return {
            "free": self.anchor_cadence_free,
            "pro": self.anchor_cadence_pro,
            "max": self.anchor_cadence_max,
            "companion": self.anchor_cadence_pro,
            "guardian": self.anchor_cadence_enterprise,
            "premium": self.anchor_cadence_enterprise,
            "enterprise": self.anchor_cadence_enterprise,
        }.get((plan_tier or "").strip().lower(), self.anchor_cadence_default)

    def quota_for(self, plan_tier: str | None) -> int | None:
        """Monthly captured-event credits. None means unlimited by contract."""
        q = {
            "free": self.monthly_quota_free,
            "companion": self.monthly_quota_companion,
            "pro": self.monthly_quota_pro,
            "max": self.monthly_quota_max,
            "guardian": self.monthly_quota_guardian,
            "premium": self.monthly_quota_premium,
            "enterprise": self.monthly_quota_premium,
        }.get((plan_tier or "").strip().lower(), 0)
        return None if q <= 0 else q

    @staticmethod
    def canonical_plan(plan_tier: str | None) -> str:
        """Normalize public plan names while accepting names from old checkouts."""
        return {
            "companion": "pro",
            "guardian": "premium",
            "enterprise": "premium",
        }.get((plan_tier or "free").strip().lower(),
               (plan_tier or "free").strip().lower())

    def seat_limit_for(self, plan_tier: str | None) -> int | None:
        """Maximum active human dashboard users. None means contract-defined."""
        key = (plan_tier or "").strip().lower()
        limit = {
            "free": self.seat_limit_free,
            "companion": self.seat_limit_companion,
            "pro": self.seat_limit_pro,
            "max": self.seat_limit_max,
            "guardian": self.seat_limit_guardian,
            "premium": self.seat_limit_premium,
            "enterprise": self.seat_limit_premium,
        }.get(key, 0)
        return None if limit <= 0 else limit

    def api_key_limit_for(self, plan_tier: str | None) -> int | None:
        """Maximum active machine keys. None means contract-defined."""
        key = (plan_tier or "").strip().lower()
        limit = {
            "free": self.api_key_limit_free,
            "companion": self.api_key_limit_companion,
            "pro": self.api_key_limit_pro,
            "max": self.api_key_limit_max,
            "guardian": self.api_key_limit_guardian,
            "premium": self.api_key_limit_premium,
            "enterprise": self.api_key_limit_premium,
        }.get(key, 0)
        return None if limit <= 0 else limit

    @property
    def is_prod(self) -> bool:
        return self.foxy_env.lower() == "prod"

    @field_validator("grading_breaker_cooldown", "grading_max_backoff", "grading_poll_interval")
    @classmethod
    def _a_wait_is_a_finite_non_negative_number(cls, value: float, info) -> float:
        """#483 · the grading loop waits these many seconds. A `nan` made each wait return at once, so the loop
        spun; an infinite or negative one is no wait a person meant either. Refused at start, by name."""
        if not math.isfinite(value) or value < 0:
            raise ValueError(f"{info.field_name.upper()} must be a finite number of seconds, 0 or more; got {value}")
        return value

    @model_validator(mode="after")
    def _require_secure_prod(self):
        """Fail fast if a prod deploy is left on insecure secret defaults."""
        # #361 · not a failure in any environment, but said at startup so it is in
        # the log of whichever service boots: the device fingerprint is keyed
        # with API_KEY_PEPPER until DEVICE_PEPPER is set, and the two cannot
        # rotate apart until it is.
        if not self.device_pepper and self.api_key_pepper:
            logging.getLogger("foxy.config").warning(
                "DEVICE_PEPPER is not set; device fingerprints are peppered with "
                "API_KEY_PEPPER. Set DEVICE_PEPPER so the two secrets can rotate apart.")
        # #417 · a previous pepper that cannot be right refuses to start, in EVERY
        # environment. Both shapes are a rotation half-done: equal values rotate
        # nothing, and a previous pepper beside a blank current one would hash
        # every new key under the empty pepper while the old keys went on working.
        if self.previous_api_key_pepper:
            if not self.api_key_pepper:
                raise ValueError(
                    "PREVIOUS_API_KEY_PEPPER is set but API_KEY_PEPPER is blank. A "
                    "rotation moves the old API_KEY_PEPPER into PREVIOUS_API_KEY_PEPPER "
                    "and sets a NEW API_KEY_PEPPER; each key is then re-hashed under "
                    "the new pepper the next time it is used. Set API_KEY_PEPPER to "
                    "the new value, or clear PREVIOUS_API_KEY_PEPPER.")
            if self.previous_api_key_pepper == self.api_key_pepper:
                raise ValueError(
                    "PREVIOUS_API_KEY_PEPPER equals API_KEY_PEPPER. A rotation moves "
                    "the old API_KEY_PEPPER into PREVIOUS_API_KEY_PEPPER and sets a NEW "
                    "API_KEY_PEPPER; with the two the same, nothing rotates. Generate "
                    "a new API_KEY_PEPPER, or clear PREVIOUS_API_KEY_PEPPER.")
        if self.foxy_env.lower() == "prod":
            missing = []
            if self.session_secret in ("", "dev-insecure-session-secret-change-me"):
                missing.append("SESSION_SECRET")
            if self.staff_session_secret in ("", "dev-insecure-staff-session-secret-change-me"):
                missing.append("STAFF_SESSION_SECRET")
            if not self.api_key_pepper:
                missing.append("API_KEY_PEPPER")
            # Live EVM anchoring must not start prod without its funded signing key —
            # fail fast here instead of lazily on the first anchor submit (anchor.py).
            if (self.anchor_enabled and self.anchor_provider.lower() == "evm"
                    and not self.anchor_evm_private_key):
                missing.append("ANCHOR_EVM_PRIVATE_KEY")
            if missing:
                raise ValueError(
                    "FOXY_ENV=prod requires strong values for: " + ", ".join(missing))
            # A shared staff/customer signing secret would let one cookie be forged
            # into the other channel — must be impossible in prod.
            if self.staff_session_secret == self.session_secret:
                raise ValueError(
                    "FOXY_ENV=prod requires STAFF_SESSION_SECRET to differ from SESSION_SECRET")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
