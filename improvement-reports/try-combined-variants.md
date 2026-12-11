# dcp try: no way to try variants on top of another one

- **Source:** the Rust dcp's match sessions on gildegold, 2026-11 (report try-stack-variants, seen by five workers)
- **Area:** `dcp try`
- **Problem:** every variant starts from the tree as it is. To try B on top of A, a worker applies A, tries B and
  then restores the source by hand, with a dirty tree in between. Since each variant is a whole definition, a
  combination also has to be written out in full.
- **Proposal:** `dcp try NAME FILE --base LABEL`: the variant LABEL stands in for the tree's definition, and every
  other variant is tried as a change against it. Or plainer: a variants file may name `//-- B on A` and dcp leaves
  combining to the generator that wrote the file. Decide which one before building.
