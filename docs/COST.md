# Cost of one assessment

AcquireKit only reads. The cost of one assessment is small and has three parts.
Prices change and differ by region. Check the pages in [Sources](#sources) before you rely on a number.

## Per-assessment estimate (one acquired account, `core` profile)

| Item | How much | Price used | Cost |
|------|----------|-----------|------|
| Bedrock input tokens (assess + plan) | about 57,000 per plan call for real accounts (measured in a live test with a parent of 1,857 resources and two small acquired accounts); about 15,000 for the sample inventory. Grows with account size | $3.00 per 1M tokens | about $0.17 per plan call; about $0.05 for the sample |
| Bedrock output tokens (assess + plan) | up to 24,576 (limits set in the code: 8,192 + 16,384) | $15.00 per 1M tokens | up to about $0.37 |
| Cost Explorer API | 1 `GetCostAndUsage` call per scan (`--no-cost` skips it) | $0.01 per request | $0.01 |
| STS, Organizations, EC2/S3/IAM/etc. describe and list calls | thousands of calls | no charge for these API calls | $0.00 |
| Lambda, AgentCore Runtime and Gateway (only if you deploy the CDK stacks) | a few invocations | pay per use | cents |
| Storage of the reports | a few MB | S3 / local disk | negligible |

Total: about **$0.25** per account for the sample size, mostly Bedrock output tokens.
Measured in a live test with real accounts: a two-account run (assess and plan for each, with two
failed attempts that were retried) made 14 Claude Sonnet calls with 547,332 input and 96,476 output
tokens, about **$3** at list price. Plan on about $3 per two-account run, not $0.50.
A large account has a bigger inventory, so more input tokens. Token counts are estimates
(about 4 characters per token), not a bill.

Not caused by AcquireKit: AWS Config. AcquireKit reads Config if it is already on. It never turns it on.
If you turn it on to get better data, Config bills per configuration item recorded.

## See the estimate before you run

```bash
acquirekit run --dry-run --target-account <ACCOUNT_ID> --parent-inventory p.json \
  --parent-account-id <PARENT_ACCOUNT_ID>
```

`--dry-run` calls nothing. It prints the planned services and regions, the Cost Explorer calls,
and a worst-case token and dollar figure. Add `--token-budget N` to a real run and it refuses to
start when the worst-case tokens (input plus output) are above N. A normal run ends with a
`Cost summary (estimate)` line using the same method.

For an Organization scan (`discover-org`), multiply by the number of accounts for the Cost Explorer
part (one call each). Bedrock cost is per `run`, not per account.

## Sources

- Amazon Bedrock pricing: <https://aws.amazon.com/bedrock/pricing/> (Claude Sonnet on-demand, per 1,000 tokens)
- AWS Cost Explorer pricing: <https://aws.amazon.com/aws-cost-management/aws-cost-explorer/pricing/> (API requests at $0.01 each)
- AWS Config pricing: <https://aws.amazon.com/config/pricing/>
- AWS Lambda pricing: <https://aws.amazon.com/lambda/pricing/>

The token prices ($3 and $15 per 1M) and the $0.01 Cost Explorer request price are the figures
this project was written against. They were not re-checked against the live pricing pages when this
file was written, and the code keeps them in constants in `acquirekit/cli.py`. Update both when prices change.
