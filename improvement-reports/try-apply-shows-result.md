# dcp try --apply: no confirmation that the tree now builds what the row said

- **Source:** the Rust dcp's match sessions on gildegold, 2026-11 (report try-apply-prints-grade)
- **Area:** `dcp try --apply`
- **Problem:** `--apply N` only prints `applied variant N label to src/x.c`. Confirming it takes a separate
  `dcp build`, and the build also shows whether other items moved (a function grown past its room shifts the ones
  after it).
- **Proposal:** after applying, print the item's line from the unit's compile, as the row did, and remind the user
  that `dcp build` judges the link. Or `--apply N --build`, which runs `dcp build` right after.
