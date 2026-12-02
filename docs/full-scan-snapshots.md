# Full scans and saved comparisons

Every measurement traverses the included scope of its chosen root and retains
directory details at every depth. Earlier trees supply comparison values and
browsing while a scan runs. The scanner records `SKIPPED` boundaries for
`node_modules`, `.venv`, `venv`, `.tox`, `.nox`, and `__pypackages__` and leaves
their subtrees out of the scan. Traversal sorts names so unchanged hardlinks have
consistent allocation attribution between scans. Regular hardlinks count once.
The scanner also skips symlinks, special mounts, and the duplicate APFS Data alias.

Each completed traversal is saved as a separate compressed parent/name tree.
The catalog in `scans.sqlite3` gives it a numeric scan ID, start and finish times,
root identity, coverage, directory and visit counts, directory allocation
estimates, and physical filesystem used/available capacity. Two scans completed
in the same second still have different IDs; they are never coalesced hourly.
Snapshot trees have no directory-count, browsing-depth or fixed-byte cutoff.

A private generation file is flushed and checksummed before a synchronous
transaction publishes its catalog record. Interrupted traversal or persistence
does not replace earlier completed scans. An inaccessible scope can produce a
completed traversal with partial coverage, which is saved with the actual error.
Measurements span a mutable filesystem over an interval; they do not claim an
atomic filesystem snapshot.

Comparisons load two saved trees of the same root and show changes in overlapping
directory totals. Added or removed directories have a known zero endpoint only
when the corresponding parent scope was measured. Inaccessible, previously
collapsed, or replaced-root coverage has unknown growth. Directory growth is
also unknown when one scan used the dependency exclusions and the other used an
earlier policy. Physical capacity is compared separately from directory estimates.

The last saved Rust-service index is imported once as a labeled legacy scan.
Its previous coverage and collapsed detail remain visible. Original generation
and service database files are preserved; unreadable legacy data is retained
with an import warning and does not block new independent scans. Cleanup plans,
quarantine and restore data use their existing private state and approval rules.
