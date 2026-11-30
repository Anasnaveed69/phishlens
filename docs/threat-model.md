# Threat model

Method: STRIDE over the data-flow diagram in [architecture.md](architecture.md).
Assets: user credentials and sessions, uploaded pages, analysis results and labels,
configuration (thresholds/rules), the trained model file, and the audit log.

## Trust boundaries
1. **Browser ↔ API** — everything from the browser is untrusted (forms, files, headers, cookies).
2. **API ↔ security engine** — the uploaded HTML is hostile content; the engine treats it as data only.
3. **App ↔ disk** — SQLite DB, stored samples and model file; only the app process should write here.
4. **Admin ↔ configuration** — config changes alter every future decision.

## Threats and mitigations

| # | Threat (STRIDE) | Where | Mitigation in code | Test / evidence |
|---|---|---|---|---|
| T1 | **Password guessing / brute force** (S) | `/api/auth/login` | Argon2id hashes; 5 attempts/min per IP+user; same error for unknown user and wrong password; constant-ish timing with dummy hash | `test_login_rate_limited`, `test_wrong_password_generic_error`, `test_brute_force_locks_out_even_correct_password` |
| T2 | **Session hijacking** (S) | cookies | Random 256-bit token, HttpOnly + SameSite=Strict cookie, only sha256 stored in DB, 30-min sliding idle timeout with an 8-hour absolute cap (no "remember me"), sessions killed on logout/role change | `tests/test_session_lifetime.py`, `test_session_cookie_flags`, `test_logout_invalidates_session`, `test_forged_or_fixated_session_rejected`, `test_password_change_flow` |
| T3 | **CSRF** (T) | state-changing endpoints | Per-session CSRF token required in `X-CSRF-Token` for POST/PUT/PATCH/DELETE, plus SameSite=Strict | `test_csrf_required_on_state_change`, `test_csrf_token_from_other_session_rejected` |
| T4 | **Privilege escalation / broken access control** (E) | all endpoints | Server-side RBAC (`require(permission)`), least privilege per role, viewer gets a restricted projection, denials audited with generic message | `test_viewer_cannot_upload_and_is_logged`, `test_analyst_cannot_access_admin`, `test_viewer_gets_restricted_view`, `test_viewer_cannot_export_or_read_raw_samples` |
| T5 | **Stored XSS from uploaded page content** (T/E) | evidence shown in UI | UI renders with `textContent` only (no `innerHTML`), strict CSP (`script-src 'self'`, no inline), evidence truncated | `test_security_headers`, `test_xss_payload_is_only_data`, `test_malicious_filename_is_sanitised` |
| T6 | **Malicious page executes / beacons out** (I/E) | feature extraction | Pure-Python parser, no rendering, no JS engine, no network requests; declared URL is parsed, never fetched | `test_scripts_are_not_executed` |
| T7 | **Unsafe file handling: zip slip, zip bomb, huge uploads** (D/T) | upload & import | Extension + content sniffing, size cap read with `read(limit+1)`, archive read in memory only, archive paths discarded, declared and actual expanded size limits, file-count limit, server-generated storage names | `test_zip_slip_and_labels`, `test_zip_bomb_declared_size_rejected`, `test_malformed_and_oversized_input_rejected`, `test_zip_with_too_many_files_rejected`, `test_oversized_fields_rejected` |
| T8 | **SQL injection** (T/I) | repository | Only parameterized queries; filter column names are fixed in code; LIKE wildcards escaped | `test_sql_injection_in_filters_is_inert` |
| T9 | **Tampering with audit records** (R) | audit log | Append-only triggers block UPDATE/DELETE; HMAC-SHA256 chain keyed by `secrets/audit.key` (outside `data/`) so a copied/edited DB cannot be re-chained; writers serialised (`BEGIN IMMEDIATE`) so concurrency cannot fork the chain; verify endpoint returns the head hash to keep externally | `test_audit_chain_valid_and_append_only`, `test_audit_chain_survives_concurrent_requests`, `test_audit_chain_is_keyed` |
| T10 | **Tampered or swapped model file** (T/E) | `models/` | Model loaded only if SHA-256 matches its metadata (and `PHISHLENS_MODEL_SHA256` when pinned) and its features exist; any load failure → rules-only + logged | `test_corrupt_model_metadata_falls_back_to_rules`, Admin → Model |
| T11 | **Sensitive data leaking into logs/reports** (I) | audit, export | Recursive redaction of secret-like keys, e-mail masking, string truncation; exports exclude raw HTML and feature dumps | `test_audit_redacts_secrets`, export test |
| T12 | **Error messages leaking internals** (I) | all | Stable error codes, generic messages, stack traces logged server-side only with a reference id | `test_errors_never_leak_internals` |
| T13 | **CSV/formula injection in exports** (T) | CSV export | Cells starting with `= + - @` are prefixed with `'` | `test_csv_formula_injection_neutralised` |
| T14 | **Unreviewed config change silently alters decisions** (R/T) | admin config | Versioned config with reason, explicit confirmation, audit entry with before/after, each analysis stores its config version | `test_admin_threshold_change_is_traceable` |
| T15 | **Denial of service via analysis flooding** (D) | analyze endpoints | 30 analyses/min per user incl. each page of a bulk import; uploads run off the event loop; size limits | `test_import_with_analysis_respects_rate_limit` |

| T16 | **Model learns a dataset shortcut** (T, integrity of decisions) | ML model | Explanations expose it (page-size features dominated small benign pages); size-feature ablation evaluated; brand-ownership feature; fixtures checked as a generalisation test | `reports/evaluation.md`, report §6.2 |

| T17 | **Over-retention of hostile/sensitive page content** (I) | stored samples | Admin purge + `PHISHLENS_RETENTION_DAYS` auto-purge of raw HTML; results keep only truncated evidence; purge is confirmed and audited | `test_purge_removes_raw_pages_but_keeps_results` |
| T20 | **Shared / admin-chosen password stays in use** (S) | user accounts | Accounts created by an admin or the demo script are flagged; every permission-checked route answers 403 `PASSWORD_CHANGE_REQUIRED` until the user sets their own password | `tests/test_force_password_change.py`, `test_first_login_forces_password_change` |
| T18 | **Unconfirmed privilege change / model swap** (E/T) | admin API | Server-side `confirm` required for role/disable changes, config changes, model reload and purge; sessions of a changed user are revoked | `test_user_management_rules`, `test_model_reload_requires_confirmation_and_is_audited` |
| T19 | **Silent failures** (R) | all | Unhandled errors return a generic 500 with a reference id and are written to the audit log as `system.error` | `test_unhandled_errors_are_generic_and_audited` |

## Residual risks
See [limitations-ethics.md](limitations-ethics.md): single-process, IP-keyed rate limiter (shared IP can lock
an account), local HTTP (no TLS) in the demo, someone holding both the audit key and the DB (or the model and its
metadata, without a pinned hash) can still rewrite them, tail truncation needs an external copy of the chain head.
An independent review (Nov 2026) found no critical issues; its medium/low findings are fixed and regression-tested.
