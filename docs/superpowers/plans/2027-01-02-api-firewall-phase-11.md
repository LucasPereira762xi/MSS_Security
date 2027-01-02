# API Firewall Learning Mode Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Collect a bounded, separate REST/GraphQL learning baseline and present human-reviewed, reversible policy suggestions without activating enforcement.

**Architecture:** One persisted learning run has an opt-in configuration switch and a fixed end time. REST and GraphQL dispatchers reuse their existing simulated policy decisions, then aggregate native outcomes per hour and normalized route/root field in a dedicated table. A report builds advisory review rows and conservative hourly rate suggestions. Admin POST actions start/end runs and apply or revert selected rate suggestions with saved previous values.

**Tech Stack:** Magento 2.4.6-p5, PHP 8.1, declarative schema, InnoDB, cron, native Admin ACL/form key, PHPUnit.

**Spec:** `../../../../../../planos/mss-security-api-firewall-plan.md`, Fase 11.

## Global Constraints

- Default learning off; no automatic enforcement, policy mutation, or change to master switches.
- A run lasts 1–30 days, initially 7 days. Expiry stops baseline collection and leaves simulated observe behavior.
- Store only normalized route/root field, method, actor type, successful integration ID when applicable, counts and UTC times. Never store token, URL, body, query, or IP.
- Native failures are separate from successful use. Unknown traffic is bounded and does not produce allowlist or rate suggestions.
- The baseline is separate from the REST/GraphQL monitoring table and remains available for review after the run ends.
- Reuse REST `RuleRepository::setRule` and GraphQL `PolicyRepository::save` for selected rate policy changes; preserve prior values for one-click reversal and idempotent apply.

## Review Focus

- Expired or manually ended runs stop baseline writes and never enable enforcement.
- Native 401/403 or GraphQL `errors` do not count as successful use.
- Duplicate GraphQL root fields charge baseline once per request; unknown route does not create unbounded keys.
- Recommendation IDs cannot be supplied to alter an unrelated endpoint or stale sample.
- Apply/revert is idempotent and uses POST, form key, ACL, audit, and a persisted prior rule.

## Task 1: Session and mode

**Files:** `Model/Learning/Session.php`, `Cron/FinishLearning.php`, `Model/Settings.php`, `etc/config.xml`, `etc/crontab.xml`, `etc/db_schema.xml`, `Test/Unit/LearningSessionTest.php`, `Test/Integration/LearningStorageTest.php`.

**Interfaces:** `Session::start(int $days, ?int $adminId): int`; `finish(?int $adminId): bool`; `activeId(): ?int`; `status(): array`; `finishExpired(): bool`. `Settings::isLearningEnabled(): bool` and `isObserve()` includes learning while enabled.

- [x] Write session tests for off by default, start, end, expiry and observe fallback; confirm RED.
- [x] Add run table and session service with bounded duration and config/cache writes; make GREEN.
- [x] Add cron expiry and DB integration test; verify no automatic enforcement.

## Task 2: Separate baseline

**Files:** `Model/Learning/Recorder.php`, REST metrics plugin, GraphQL adapter, baseline schema, unit/integration tests.

**Interfaces:** `Recorder::record(int $runId, RequestContext $context, string $outcome, int $now): void`, called once per REST request and once per distinct GraphQL root field; `$outcome` is `native_success`, `native_failure`, or `would_block`.

- [x] Write failing tests for native success/failure, unknown bounds, integration ID and duplicate field dedupe.
- [x] Add atomic hourly aggregate upsert and integration into both dispatchers; make GREEN.
- [x] Verify REST/GraphQL native behavior and telemetry failure isolation in unit tests.

## Task 3: Report and recommendations

**Files:** `Model/Learning/Report.php`, `Model/Learning/Recommendations.php`, unit/integration tests.

**Interfaces:** `Report::summary(int $runId): array`; `Report::rows(int $runId, int $page, int $size): array`; `Recommendations::forRun(int $runId): array` with stable IDs, current policies and proposed hourly rate limit.

- [x] Write failing tests for `not_observed`, failed-only traffic, guest review, sample window and hourly rate margin.
- [x] Query current REST catalog and GraphQL root fields, aggregate successful samples only, and produce advisory rows. Make GREEN.

## Task 4: Explicit apply and reversal

**Files:** `Model/Learning/Applier.php`, application table, Admin POST controllers and tests.

**Interfaces:** `Applier::apply(int $runId, string $suggestionId, string $expectedCurrentHash, int $adminId): bool`; `revert(int $applicationId, int $adminId): bool`.

- [x] Write failing tests for idempotence, stale policy conflict, previous value and reversal.
- [x] Implement selected rate change only after validating a current suggestion; store prior rule and audit. Make GREEN.
- [ ] Verify POST/form key/ACL in an authenticated Admin session and no master switch writes in an installed HTTP cycle.

## Task 5: Admin review and phase evidence

**Files:** Admin page/block/template, ACL/menu/layout, README, progress, evidence.

- [ ] Verify status, sample quality, pagination, current/proposed values, and review-only labels in an authenticated Admin session.
- [ ] Verify installed HTTP learning cycle and cleanup. DI compile, dry-run and suites passed locally.
- [x] Document coverage limits and open installation/Admin/checkout/ERP gates. Stop before release/deploy.
