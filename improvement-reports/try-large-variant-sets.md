# dcp try: large variant sets give no progress, no early stop and no ranking

- **Source:** the Rust dcp's match sessions on gildegold, 2026-11 (reports try-progress-stop-on-byte, try-sortable-output)
- **Area:** `dcp try`
- **Problem:** generated variant files (permutations of a few lines) reach hundreds or thousands of variants. A
  5040-variant run took about 135 s with the Rust dcp, ran past an agent's 2-minute tool timeout, and printed nothing
  until the end. Its rows come in file order, so finding the best means piping through `sort`, which mixes the
  header line in with the rows.
- **Proposal:**
  - a progress line on stderr (n/N, the best so far);
  - `--stop-on-byte`: end the run at the first byte variant;
  - `--sort`: rows by differing bytes (then size), with `--top N`.
- **Check first:** the Zig try compiles in parallel, so time a large set before building this.
