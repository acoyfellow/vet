---
layout: ../../layouts/Docs.astro
title: Documentation
description: "vet — CASA Tier 2 / OWASP ASVS security scanner documentation"
---

Vet is a command-line security scanner that automates CASA Tier 2 and OWASP ASVS Level 2 checks against web applications. Point it at a URL, get a JSON report of pass/fail results mapped to specific ASVS controls.

## Tutorials

Learn vet step by step.

- [Scan your first app in 5 minutes](/docs/tutorial) — Install vet, run a scan, read the results, fix a finding, and verify the fix.

## How-to Guides

Solve specific problems.

- [Add vet to your CI pipeline](/docs/howto-ci) — Run vet on every push or PR with GitHub Actions or GitLab CI.
- [Scan OAuth apps](/docs/howto-oauth) — Test OAuth flows for CASA compliance using `--client-id` and `--client-secret`.
- [Scan specific categories](/docs/howto-categories) — Use the `--only` flag to run a subset of probes.

## Reference

Look up flags, output schemas, and check IDs.

- [CLI Reference](/docs/reference) — Every command, flag, output field, category, and ASVS control ID.

## Explanation

Understand the background and design decisions.

- [What is CASA Tier 2?](/docs/explanation-casa) — Google's security review program, tier system, and how vet fits in.
- [OWASP ASVS mapping](/docs/explanation-asvs) — How vet's checks map to ASVS controls, what's covered, and what still needs a human.
