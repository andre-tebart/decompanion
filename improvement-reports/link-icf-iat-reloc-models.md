# Link layout questions dcp cannot answer before the link: ICF survivors, import order, .reloc size

- **Source:** server.dll session 2026-12-08 (gildegold), the CRT worker (commit c67407d1)
- **Area:** `dcp layout icf`, `dcp link` notes, the report's section comparison
- **Problems:**
  1. **ICF survivor of a changed removed function.** Adding a function that /OPT:REF removes still changes /OPT:ICF's
     survivors (LINK's qsort over the COMDAT keys): the server's removed `srv_Talk` decided whether a_map.obj's or
     a_cmp.obj's static `strncnt` survives (0x1001df35; the wrong one shifts LIBCMT's .text from isctype on by
     -0x2b). `dcp layout icf` reports the survivors only after a link; the worker found the working body size
     (raw 160, 6 relocations; 13 smaller bodies failed) with an outside simulator (scratch icf.py). Wanted: a what-if
     (`dcp layout icf --simulate`) that names the key sizes / orders that keep the image's survivors.
  2. **Import order and hidden imports.** Rich Import0 is 2 short (125 vs 127): two imports that removed code pulled.
     LINK orders each DLL's IAT by qsort of the import contributions in pull order; a simulation (scratch iat2.py)
     says the two are WS2_32 imports pulled after position 36, but cannot say from which object. dcp notes only
     whether the IAT order equals the image's. Wanted: the pull-order model in `dcp link`, with the positions where a
     missing import would restore the image's order.
  3. **.reloc virtual size.** Ours 0xc57c, the image's 0xef34, with the same 3114 entries in 42 pages: LINK seems to
     size .reloc from the input objects' relocations including those of code /OPT:REF removes. Wanted: the report
     explains the difference (`.reloc vsize: 0x29b8 more in the image: relocations of removed code our objects lack`)
     and, if derivable, per-object estimates, which measure the removed code the trimmed copies are missing.
- **Repro:** gildegold c67407d1, `dcp --target server link` / `report` / `rich`.
