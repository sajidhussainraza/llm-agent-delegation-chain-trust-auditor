# Scoring

Every audit starts at 100 and deducts per finding:

| Severity | Deduction |
|---|---|
| Critical | 25 |
| High | 15 |
| Medium | 8 |
| Low | 3 |

The score is floored at 0. Grades: A 90+, B 75+, C 60+, D 40+, F below 40.

Verdicts follow the worst finding present: any critical finding is
`CRITICAL`, otherwise any high is `EXPOSED`, otherwise any finding is
`REVIEW`, and no findings is `CLEAN`.

Use `--fail-on <severity>` in CI to exit with code 2 when a finding at or
above that severity exists, for example `--fail-on high` blocks merges that
introduce high or critical delegation risks.
