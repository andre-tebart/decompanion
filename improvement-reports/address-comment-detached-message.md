# M.gen error when a function is inserted between an address comment and its definition

- **Source:** server.dll session 2026-12-08 (gildegold), the final /OPT:ICF fit worker (dcp ada05e2)
- **Area:** source scanning (M.gen), the error message
- **Problem:** the fit's generator inserted a minimal function into src/srv/cm.c between an address comment and the
  function it belongs to. The comment then attached to the new function, and dcp reported
  `error ill-formed M.gen 0x1000b9d0 unit cm: the object defines cm_ExProofExecuted ..., no address comment`.
  The rule is fair (the comment sits directly above its function), but the message names the function that lost
  its comment, not the one that took it or the line where the comment is now.
- **Proposal:** when an address comment's address matches a function that has no comment, and the comment sits above
  another function, say so: `src/srv/cm.c:812: the address comment of cm_ExProofExecuted (0x1000b9d0) is above
  cm_GoodBldSum (line 812); cm_ExProofExecuted starts at line 820: move the comment or the inserted function`.
- **Repro:** at gildegold b36b41f1, move `cm_GoodBldSum` in src/srv/cm.c between `cm_ExProofExecuted`'s comment and
  its definition, then `dcp --target server build`.
