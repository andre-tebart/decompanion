# dcp try: a variant can change only the function's own definition

- **Source:** the Rust dcp's match sessions on gildegold, 2026-11 (reports try-header-variants, try-prelude-block, seen by six workers)
- **Area:** `dcp try`
- **Problem:** many levers sit outside the definition:
  - an `__inline` helper or a macro above the function;
  - a prototype in a header, e.g. when a variant changes a return type and the header no longer agrees;
  - a struct declared in a header, which changes other functions of every unit that includes it.

  A variant replaces only the definition, so these need hand edits and a full build.
- **Proposal:**
  1. a prelude in a variant: text after a `//-- prelude` line inside the section goes in front of the definition,
     and `--apply` writes it there too;
  2. header variants: `dcp try --header include/x.h FILE`, where each section is the header's whole new text and
     every unit including it is compiled. The rows are the changed items of those units (fallen or newly byte),
     judged like `dcp check`.
