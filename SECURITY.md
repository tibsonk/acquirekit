# Security Policy

## Reporting a Vulnerability

Please do not open a public issue for security problems. Use GitHub's private
vulnerability reporting ("Security" tab > "Report a vulnerability") on this
repository. Include the affected version, steps to reproduce, and the impact.

We aim to acknowledge reports within 7 days.

## Scope and Design Notes

- AcquireKit is designed to be read-only. The customer-deployed IAM role
  carries an explicit Deny on mutating actions.
- Never commit AWS credentials, ExternalId values, or real account data.
  Fixtures must use placeholder values.
- This project is not an official AWS product.
