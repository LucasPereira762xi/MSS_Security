# GraphQL Firewall Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Protect Magento GraphQL operations by transport and root field before resolver execution, with opt-in limits and protocol-aware telemetry.

**Architecture:** A GraphQL-area plugin validates the request and inspects the AST with the installed webonyx parser. It reads root field policies from a dedicated table and reuses the existing actor, IP, integration, rate counter, metrics, history and event services. A separate Admin page exposes discovered Query and Mutation fields and their policies. All enforcement defaults off.

**Tech Stack:** Magento 2 PHP 8.1, webonyx/graphql-php, declarative schema, PHPUnit, Magento Admin.

**Spec:** `../../../../../../planos/mss-security-api-firewall-plan.md`, Fase 10.

## Global Constraints

- Work on `main` after `git pull`, as the user requested.
- Do not implement Fase 11 or enable GraphQL rules by default.
- Do not persist query text, variables, aliases, arguments, or raw payloads.
- Preserve native GraphQL behavior and REST regression behavior when controls are off.

## Review Focus

- Operation selection, aliases, fragments and cycles cannot bypass a denied root field.
- A denied multi-field operation never starts any resolver.
- GET and POST, unsupported batches, introspection and `__typename` follow documented rules.
- Authenticated identity comes from the Magento GraphQL context.
- Each request increments rate and metric counters at most once per applicable rule.

## Task 1: GraphQL AST inspection and bounded limits

- [ ] Add failing tests for root field extraction, operation ambiguity, aliases, fragments, cycles, introspection, depth and node count.
- [ ] Confirm RED, then implement the inspector and re-run focused tests GREEN.
- [ ] Add an opt-in pre-parse byte guard and tests for GET, POST and unsupported batching.

## Task 2: Policy, identity, rate and telemetry

- [ ] Add failing tests for disabled defaults, field and transport veto, guest/customer/integration identity, IP, and one rate charge per request.
- [ ] Confirm RED, then implement GraphQL policy storage and evaluation, reusing existing counter and network helpers.
- [ ] Add failing tests for 403/429 JSON responses, Retry-After, history and aggregate metrics with protocol `graphql`.
- [ ] Confirm RED, then implement the GraphQL request adapter before resolver execution and telemetry hooks.

## Task 3: Admin GraphQL controls

- [ ] Add failing tests for actual schema root discovery, ACL, form key, validation and safe rendering.
- [ ] Confirm RED, then add dedicated GraphQL Admin page, CRUD controls, configuration and declarative schema.
- [ ] Verify UI components against Magento XSD and local Admin rendering where available.

## Task 4: End-to-end gates and documentation

- [ ] Run GraphQL test matrix through HTTP with temporary rules and restore configuration.
- [ ] Run all child and parent tests, XML validation, DI compile and REST regression HTTP.
- [ ] Document cache/CDN and batching coverage, test evidence, limits and remaining homologation gates.
- [ ] Review diff against Fase 10 acceptance criteria; do not advance to Fase 11.
