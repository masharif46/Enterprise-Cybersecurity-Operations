# Published evidence

Only reviewed, sanitized, actually observed test results belong here.
The retained reports and six dashboard screenshots are operator-published observations. Use `make publish` for additional passing aggregate JSON reports;
review the resulting summary and screenshots before committing. For AWS checks and scanner
reports, prepare a short manually reviewed summary, excluding account IDs, bucket names,
keys, usernames, private IPs and operational logs. Never copy the `.lab` or `evidence/raw` tree.

Dashboard screenshots are indexed by [core capture](dashboard-browser-summary.json) and [supplemental capture](dashboard-security-views-summary.json). The evidence index verifies each referenced file hash. Review the manifest and image before committing changes; keep raw reports and browser data private.
