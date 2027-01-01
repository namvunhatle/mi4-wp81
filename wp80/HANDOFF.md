# First assignment for the WP8.0 port

Work from the repository root on `port/wp80-gdr3`. Read the [plan](README.md)
and [WP8.1 baseline](../docs/how-it-works.md). At handoff the plan is committed,
the firmware directory is empty, and no WP8.0 compatibility results exist.

## Implement the offline import comparison

Start with the import resolution part of phase 2 using synthetic test fixtures.
Real firmware is needed for validation and can be supplied later. Keep changes in
`wp80/`. Leave the original build, flash scripts and phone untouched.

Proposed interface from the repository root, once implemented and supplied
with extracted MainOS trees containing Windows/System32:

```sh
python3 wp80/compare_drivers.py --mi4 work-wp80/t10 --wp81 work-wp80/t81 \
  --wp80 work-wp80/t80 --out work-wp80/reports/drivers.csv
```

- Inventory Mi 4 driver candidates and document how the set is selected.
  Distinguish vendor drivers from inbox drivers where evidence permits.
- Compare each driver's PE imports against each OS independently. Follow
  forwarded exports with cycle detection. Handle named and ordinal imports.
  Distinguish missing symbols from unavailable or unreadable evidence.
- Use the CSV columns in the plan. Mark unexamined fields unknown. A resolved
  import set is only an import check. Leave catalog, KMDF and registry
  verification as explicit follow-up work.
- Add synthetic tests for matching imports, a WP8.1-only export, a missing
  provider, ordinals, forwarding, cycles and malformed files. Verify stable
  CSV ordering and clear errors for missing input directories.
- Document dependencies and usage. Run
  `python3 -m unittest discover -s wp80/tests` and report the result, changed
  files and remaining unknowns. Keep firmware and extracted files out of Git.

When real inputs arrive, reconcile results with the 69-driver baseline and
qccdi8974.sys observation before drawing conclusions. Do not hard-code those
counts or exceptions. Stop this assignment at the report and tests.
