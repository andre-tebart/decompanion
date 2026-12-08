# `dcp layout icf` cannot judge /OPT:ICF groups of library members

- **Source:** server.dll session 2026-12-08 (gildegold), the final /OPT:ICF fit worker (gildegold b36b41f1, dcp ada05e2)
- **Area:** `dcp layout icf`
- **Problem:**
  - For the server, `dcp --target server layout icf` lists 5 groups. The 4 of cm.obj carry the original's survivor
    by address (`original='0x1000e7e0 (cm)' survivor=same`), which is right. The group of LIBCMT's two static
    `strncnt` copies (a_map.obj / a_cmp.obj) shows `original=-  survivor=unknown`.
  - The project's own simulator (gildegold tools/icf/icfsim.py) counts 7 groups. The two dcp does not list are
    initcoll's `___init_collate` vs `___init_dummy` and initmon's `fix_grouping`, both of library members.
  - The fit had to match all 7: a wrong library survivor shifts the CRT's .text (the strncnt case: -0x2b from
    isctype on). With no original survivor from dcp, the project's reference for these groups came from a model
    prediction. One of its cm survivors was wrong too (`cm_ExUpdateSmoke` instead of `cm_ExDecisionValue`), and nothing
    compared it with dcp's view, which had the right one. That cost a full fit round.
- **Proposal:**
  - Name the original's survivor of a library-member group from the placed members: `dcp libs` already places
    LIBCMT's members at their image addresses, so the member whose copy lies at the group's place is the survivor;
    a static's copy is identified by its object.
  - List every group LINK's /VERBOSE log folds, library groups included.
  - A machine-readable form (`--json`: group, members with object and key, ours, the original's) that tools can use
    as their reference instead of a saved prediction.
- **Repro:** `dcp --target server layout icf` and `--all` at gildegold b36b41f1.
