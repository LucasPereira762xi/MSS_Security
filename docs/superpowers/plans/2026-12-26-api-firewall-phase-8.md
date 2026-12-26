# API Firewall Phase 8 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Aggregate REST usage hourly, expose a read-only Admin dashboard and parent indicators, and add an observe mode that records hypothetical MSS vetoes without blocking.

**Architecture:** An outer REST dispatch plugin records one outcome per request; the existing guard provides the policy decision to a request-local trace. Storage uses an atomic upsert keyed by hour, route template, method, actor type and result. Admin reads aggregate queries; cron purges old rows. No raw URL, token, body, actor ID or IP is stored.

**Tech Stack:** Magento 2.4.6-p5, PHP 8.1, MySQL/InnoDB, PHPUnit 9.

**Spec:** `planos/mss-security-api-firewall-plan.md`, Phase 8.

## Global constraints

- REST only; no GraphQL or individual request history.
- Existing enforcement remains off by default. Observe mode never blocks an MSS decision.
- Preserve Magento native ACL and HTTP responses. Telemetry failure must not affect requests.
- Use bounded `_unknown` route and method values; aggregate only safe dimensions.

## Tasks

- [x] Add tests for request-local decision capture, one write per dispatch, native failure distinction, observe mode and unknown route.
- [x] Implement mode setting, guard trace and outer REST dispatch instrumentation; run targeted tests RED then GREEN.
- [x] Add aggregate schema, atomic storage, configurable 30-day retention and batch cron; test with real DB, including purge and sensitive-data exclusions.
- [x] Add Admin dashboard with period filter, totals, top endpoints, actor split, blocked and would-block rates, empty state and pagination. Add parent `IndicatorProvider` with explicit period.
- [x] Run unit/integration suites, lint, XSD, DI, controlled HTTP measurement and document coverage, latency and open gates. Stop before Phase 9.

## Review focus

- Repeated router matching cannot cause duplicate metric writes.
- Native exceptions retain native response; observe does not invoke a veto or publish a blocked event.
- Unknown paths, forged method headers and sensitive request data cannot become table dimensions.
- Upsert and retention remain bounded under concurrent traffic.
