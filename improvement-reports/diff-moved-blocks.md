# dcp diff: a block laid out elsewhere reads as a deletion plus an insertion

- **Source:** the Rust dcp's match sessions on gildegold, 2026-11 (report asmdiff-moved-block-view)
- **Area:** `dcp diff`
- **Problem:** when VC6 places the same basic block elsewhere, the diff shows `-` lines in one place and `+` lines in
  another. Pairing the blocks by hand took about 10 minutes per function.
- **Proposal:** after aligning, match the unpaired runs by content (instructions equal, branch offsets ignored) and
  mark them `moved`, e.g. `  block +0x40..+0x58 = original +0x70..+0x88 (moved)`, instead of a deletion and an
  insertion.
