# Working on hedateru

Use the [README](README.md#laws) for the guarantees a change must preserve.
For a bug fix, add a regression case that fails before the fix and keep a
passing control. Use synthetic fixtures. Keep customer data and credentials
out of tests, logs, and pull requests.

Record the decision, the checks you ran, and any remaining uncertainty in
the pull request. Follow the [development checks](README.md#notes) and
request independent review before merging. Publishing a release requires
separate approval.
