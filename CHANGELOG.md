# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2025-07-01

### Added

- Module 1: Discovery — read-only AWS environment inventory scanner
- Module 2: Security Posture Assessment — baseline comparison with 8-dimension rule engine and Claude-powered analysis
- Module 3: Conflict Detection — CIDR overlap, naming collision, IAM contradiction, security group overlap, and resource quota analysis
- Module 4: Merge Plan Generation — Claude-powered phased integration roadmap with dependency graph
- Module 5: Integration Tracker — AWS Config-based remediation progress monitoring
- CLI entry points: `acquirekit-discover`, `acquirekit-assess`, `acquirekit-conflicts`, `acquirekit-plan`, `acquirekit-track`
- Customer-facing CloudFormation template for read-only role deployment
- Dual output format (JSON + Markdown) for all modules
- Property-based test suite (612 tests, hypothesis)
