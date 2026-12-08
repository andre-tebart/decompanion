# decompanion

`dcp` is a tool for byte-matching decompilation of 32-bit x86 Windows programs built with **Visual C++ 6**: you
rewrite a program in C until the original compiler turns your sources back into the original's exact bytes, and
dcp keeps track of how far you are.

It maps every address of the original over time. At the start nothing is known; as units, functions and data are
declared, drafted and matched, more and more of the image is explained, and dcp can always say what is at an
address, which source line it comes from, and where the mapping contradicts itself. A project is done when every
function is byte-identical and the whole program links to the original image.

What it does:

- **Layout**: finds function starts, unit (translation unit) boundaries, library code (the CRT and static
  libraries placed from their archives), imports and data, from the image itself and from your declarations.
- **Drafts**: writes a first C version of a function from Ghidra's pseudocode, with the names the project
  already knows.
- **Matching**: runs the project's own build (Ninja, compiling with the original toolchain) and grades every
  function: byte (its bytes and every reference match the original's) or draft; `asmdiff`, `diffclass` and `frame` show why a function differs, `try` compiles variants.
- **The gate**: `dcp check` builds, replays the build's link and fails on errors and on any grade that fell below
  the baseline (`ledger/grades.tsv`); regressions you want are declared as debt.
- **Queries**: `dcp functions` lists every function with its grade, distance, failing rules, source state and
  journal, filtered and sorted as you ask; `dcp progress` sums it all up. dcp prescribes no order of work: you (or
  your scripts and agents) choose what to tackle next from these.
- **The journal**: `dcp journal add` records per function what was tried and counts the attempts
  (`ledger/journal.tsv`), so a query can find what was attempted often or never.

Every command answers from a store the project's daemon keeps current; reads take a few milliseconds.

## Requirements

- Windows (x64 host)
- **Visual C++ 6.0** with the service pack and Processor Pack your target was built with (`dcp toolchain` reads
  the target's Rich header and names the builds it needs)
- the project's own build: **Ninja** (with CMake, or a build.ninja written by hand) that compiles and links the
  sources with that VC6
- **Ghidra** 12 with JDK 21, for drafts (optional)
- **LLVM** (libclang), for `dcp lint` (optional)

## Install

With [uv](https://docs.astral.sh/uv/), from a release (no Rust needed):

```
uv tool install "decompanion @ https://github.com/andre-tebart/decompanion/releases/download/v0.1.0/decompanion-0.1.0-py3-none-win_amd64.whl"
```

or pinned per project, in the project's `pyproject.toml` (then `uv sync --group dcp` and `uv run dcp ...`):

```toml
[dependency-groups]
dcp = ["decompanion==0.1.0"]

[tool.uv.sources]
decompanion = { url = "https://github.com/andre-tebart/decompanion/releases/download/v0.1.0/decompanion-0.1.0-py3-none-win_amd64.whl" }
```

From source (Rust stable; without Visual Studio, use the GNU host: `rustup set default-host x86_64-pc-windows-gnu`):

```
cargo install --path .
dcp self install      # later: rebuild this checkout and replace the installed dcp
```

## Getting started

```
dcp init mygame "C:/Games/Game/Game.exe"   # a git repository around the binary; [build] dir = "build-cmake"
cd mygame
dcp setup                                   # runs every rule, the analyzer's export, prints the open obligations
dcp toolchain                               # the Rich header's compiler and linker builds, the installs found
dcp progress                                # how far the project is
```

The build is the project's own: write it (CMake + Ninja, or a build.ninja by hand) so that it compiles the sources
with the VC6 the Rich header names and links the image, and so that it builds without dcp. Its compiler, flags,
libraries, resources, link options and link order are its definition; dcp reads them (see The client's build). The
one decision dcp asks for is the analyzer, an obligation (a finding of the category `obligation` with its evidence),
made with a reason: `dcp analyzer declare --why "..."`.

Then the work is layout (`dcp layout units`, `dcp unit new`, `dcp draft ADDR`) and matching (`dcp build`,
`dcp grade`, `dcp asmdiff NAME`, `dcp try`), with `dcp check` as the gate before each commit. `dcp <command> -h`
describes each command.

`dcp build` runs the build, ends with the replay of its link, and names the gate's errors of the linked image
in its summary before the `grades:` line, as `dcp check` does: fields of one record (two objects one function
addresses through one register expression) that the link puts at another distance than the original's (`M.layout`,
across units and sections too), and functions the original's /OPT:REF removed that ours links (`removed:`):

```
  link errors=1  M.layout=1  (the gate fails on them: dcp check)
    M.layout: sv_WeatherFrame addresses sv_SeasonClimate and sv_Weather through one register expression [eax*4 + X]: ...
```

A byte match is not byte when a reference of ours is a number in the original: an absolute relocation of ours (`and
esi, offset txt_Keys + 0x181bf`) at a field the original's base-relocation table does not list (without a table: whose
value lies outside the image) equals the original's number at this layout only. The grade is draft and the site an
error, `M.addrconst at +0x1c: ours relocates &txt_Keys + 0x181bf (0xffffff at φ's address), the original's field
holds the number 0xffffff (no base relocation there); the bytes match at this layout only: write the number`.

## Queries

`dcp functions` has one row per function of the target; its options combine:

```
dcp functions --source none --unit net             # the functions of unit net without a source yet
dcp functions --below byte --sort dist -n 10       # the ten closest functions that are not byte yet
dcp functions --code draft --json                  # every draft function, one json object per line
dcp functions --failing M8 --sort size --desc      # the largest functions with a reference difference
dcp functions --attempts 3.. --sort attempts       # the functions tried at least three times
dcp functions --below byte --shard 1/4 --count     # how many of the work shard 1 of 4 holds (a stable split)
dcp progress --units                               # the totals, and one row per unit
dcp journal add NAME "the loop is a do/while; the frame still differs" --attempt
dcp journal list NAME
```

A project made with an earlier dcp moves its `@deep` / `@hard` / `@stuck` notes and `ledger/attempts.tsv` into
the journal with `dcp migrate journal`.

## Configuration

`decompanion.toml` in the project root:

```toml
[build]
dir = "build-cmake"                # the directory of build.ninja (project-relative or absolute; not build/)
ninja = "{ninja}"                  # default: ninja on PATH
# command = ["ninja", "-C", "build-cmake"]   # default: <ninja> -C <dir> -k 0

[target]
name = "game"                      # the store's name and the ledgers' first column (default: the binary's stem)
path = "{game}/Game.exe"
sha256 = "..."                     # written by dcp init
output = "Game.exe"                # the build's output that is this target's image (default: the binary's file name)

[toolchain]
include_dirs = ["{dxsdk}/include"] # the front end's system headers before VC98/Include

[analyzer]
root = "{ghidra}"

[paths]                            # the directories outside the project; `{name}` stands for one anywhere above
game = "C:/Games/Game"
ninja = "C:/Tools/ninja.exe"
dxsdk = "C:/Tools/DXSDK61"
ghidra = "C:/Tools/ghidra_12.1.4_PUBLIC"
```

### The client's build (`[build]`)

The build is the project's (CMake + Ninja, or a hand-written build.ninja); dcp reads it and never writes it. A
project without `[build]` is an error that names the table to add. A target has only name, path, sha256 and
output; compiler, linker, cflags, archives, resources, import_defs, library_order, link_time, kind, base,
exports_def, units and defines are the build's, and naming one is an error. `[toolchain]` keeps include_dirs (the
front end's view); its root is the one the build's CL.EXE lies under.

What dcp reads (`ninja -t compdb` and `ninja -t commands <output>`, cached in build/ninja.json until build.ninja or
a file it includes changes): each target's link line and the objects on it in order (its units, with the
compiled units no link names after them), each unit's compile command (a launcher before CL included), its /D
defines and /I directories (the front end's view of the target), the libraries in order (an archive of its own
or an import library), /DEF, /SUBSYSTEM or /DLL, /BASE, /MAP and the variables set before LINK.EXE (LNKCRT_TIME).
Before the build is configured (no build.ninja yet) a target's units are the files `src/<unit>.c` holding a
function or a datum with an address of it, and nothing compiles.

`dcp build` runs the build's command, takes each unit's object as the build left it (a failed unit's errors from
Ninja's `FAILED:` blocks), grades, and replays each target's link in build/link/<target>/ with /VERBOSE and /MAP
(they do not change the image): `note replay: the same bytes as the build's <output>` (else an error), then
`note image: the original's byte for byte` or the first difference. A trial compile (dcp try, grades of a
variant, listings, data trials) replays the unit's command byte for byte but for the object, the flags added
before the source and, for a scratch copy, the source (its directory first among /I; the copy's `#line 1` names
the unit's file, so `__FILE__` is spelled as the build's command line spells it when the build compiles relative
paths from the project root). What the image implies of the build (the units' order, the library search order)
dcp states as notes; the build's definition stays the client's.

The toolchain the build uses is checked against the image: `C.toolchain` compares the compiler and linker builds
of its VC6 installation with the Rich header's entries. A link whose output depends on the clock (LINK 6 stamps
TimeDateStamp with `time(NULL)`) needs the patched toolchain: its `VC98/Bin/LINK.EXE` imports `time` from the
`LNKCRT.dll` beside it, whose `time()` returns the environment variable `LNKCRT_TIME` when set (`0x` hex or decimal
seconds since 1970). The build sets it before LINK.EXE; dcp never passes its own environment's `LNKCRT_TIME` to a
tool.

### The link report

The replayed link's report compares the linked image with the binary, as notes:

- **Imports**: a library of the link line provides a DLL when its file name is the DLL's (KERNEL32.dll:
  `kernel32.lib`) or its first linker member names the DLL's import descriptor. An unresolved import is an error per
  DLL (`no library of the link line provides KERNEL32.dll (...): the build links no kernel32.lib`). The import
  directory (`import directory: the image's (10 DLLs in its descriptor order)`, else the DLLs only one side has and
  the descriptor order of the common ones), each DLL's address table and imports, and the hints per DLL (`import
  hints of KERNEL32.dll (...KERNEL32.LIB): 72 of 160 the image's; ours/the image's: Sleep 662/839, ...`): they tell
  which SDK's libraries the original was linked with.
- **Data libraries**: an archive member that holds COMDAT data only (a GUID library's `dxguid.obj`) against the data
  the binary holds: `data of strmiids.lib (strmiids.obj): 7 of the image's 7 linked, 1 at the image's addresses, 6
  in the image's order; first out of order: ...; Rich 28.9178 the image's`. LINK places the data of one object in its
  section order, so the binary's order comes from the objects that define the data: the names the sources reference
  (two names of the same bytes are two sections), the build of the library (its Rich entry against the binary's), or
  a unit of ours that defines them in the binary's order (INITGUID / DEFINE_GUID).
- **Library order**: LINK searches the libraries in command-line order, and that order shows in the binary: the
  import directory holds the DLLs' descriptors in the order LINK searched their import libraries, library code and
  data lie in search order, and the Rich header lists the comp ids in reverse order of the first object that carried
  each. The link line's import libraries against the import directory's descriptor order are an error; the other
  chains are a note with the order the image implies: `library order of the image: .text: dinput.lib < mss32.lib <
  ddraw.lib < libc.lib; Rich: dxguid.lib < ddraw.lib; ...; ours against Rich (ddraw.lib before dxguid.lib); the image
  implies the search order ...`.
- **Header**: the headers up to SizeOfHeaders (`header: the image's (1024 bytes byte for byte)`, else the fields that
  differ, a field a link option sets named with it: `ImageBase (ours 0x400000, the image's 0x10000000: the link's
  /BASE:0x10000000 gives it)`), the resources (`resources: the image's`, the data entries taken relative to the
  block) and the exports (`exports: the image's (3: names, ordinals, functions)`, else what differs).
- **Entry**: the CRT start-up calls the user entry by its name (`WinMainCRTStartup` calls `WinMain`): another name
  is an error (`the CRT start-up calls WinMain; the function at the image's 0x0053ccf0 is named main_Unk53ccf0 in the
  sources: name it WinMain (dcp rename main_Unk53ccf0 WinMain)`).
- **Dropped**: a function with an address of the binary that /OPT:REF drops (LINK's `/VERBOSE` log) is listed
  under `dropped=N`: the original's link kept it, so the reference is missing from the sources. Once no name is
  `undrafted` a dropped function fails `dcp check` (`link:dropped=N`).

The unresolved names are classed: `data`, `renames` (a name the binary gives a function the sources name
otherwise), `aliases` (a datum the sources name twice: `_xW  ->  x  (0x...; one name per datum: dcp rename xW x, or
a view #define xW (*(T *)&x))`; dcp generates no object), `undrafted` (no source at the address yet, an export
included) and `other`.

### Exports

`dcp exports def` drafts a DLL's module definition from the binary's export table (LIBRARY, each export by ordinal:
`NAME @N`, `NAME=SYMBOL @N` when the sources name the function otherwise, `SYMBOL @N NONAME`, `DATA`, a forwarder
`NAME = DLL.F @N`), written to the link line's `/DEF` file (else `src/<target>.def`) when none is there yet, else
printed; the build passes it to LINK. A binary with exports whose link line has no `/DEF` is a link error.

### Several binaries from one source tree

A project can hold more than one target: the binaries that were built from the same sources (a game's executable,
its server DLL, a second build of the executable). `dcp target add NAME PATH` appends a `[[target]]` table; the
single `[target]` table becomes the first of the list and stays the default target. The build links each target's
image (`output`).

- `dcp --target NAME <command>` works on that target; without it a command works on the default one. `dcp toolchain`,
  `dcp check` and `dcp promote` cover every target; `setup`, `build`, `report`, `link`, `lint` and `progress` take
  `--all-targets`.
- Each target has its own store (`build/<name>.sqlite`) and its own grades (the ledgers' first column).
- An address of another target than the default one carries its name, in the sources and in `decl/*.dcl`:

  ```c
  /* 0x4616d0, server:0x10001000, computes the Adler-32 checksum of a buffer */
  ```
  ```
  server:0x10001000 boundary start tu=adler32 -- ...
  ```
- How the original was structured is the client's to decide; dcp prescribes none of it. A target may compile a file
  shared with another target (with `#if` on the targets' macros where the binaries differ, or whole), a file of its
  own, its own trimmed copy of another target's file (`src/srv/ai.c` beside `src/ai.c`, both defining `ai_Think`), a
  unit of data only, or any mix. A name is unique per target, not per tree: a definition belongs to the targets whose
  units hold its file and whose view of the file (its `#if`) holds it. A target's units are the compiles its link
  needs, in its link order; each target reads each of its files as its compile does (its /D defines): functions,
  data, address comments and names all come from that target's view.
- The link order is the target's object order for the layout checks too. L3 (the literals of a data section follow
  the object order) judges a literal by the unit that defines it in the sources: a datum with an address that holds
  it (`char fmt[] = "...";`), else the unit whose object contributes the copy LINK places there: a pooled literal
  (`??_C@`, /Gf, which VC6's /O1 and /O2 imply) is one copy, the first object's in the order, even when only another
  unit's function references it; an object's own literal (`$SG`, no /Gf) is its copy, the k-th of the image's
  literals of those bytes the k-th copy in the order. Else (no object yet, or the counts differ) its first user's
  unit. A literal whose slot lies apart from its user's code is a unit at that slot that holds it (a unit whose code
  /OPT:REF removed entirely owns its literals at its place, a function dropped that uses the same string, or a
  datum), not an exception.
- `dcp --target NAME link` notes the units the image holds in its order when the build's link order differs (by the
  address comments, each with its evidence: `code` at its first function, `data` for a unit of data only), a linked
  unit the image shows no trace of, and a unit the image holds that the build does not link. A unit of data only
  (its code all removed by /OPT:REF) is placed by where its data lies among the code units' data, per section: its
  data with an address, and the image's literals its object holds (a code unit's literals by their first user). The
  evidence names each section's place (`src/net.c data 0x10027950 (.data 0x10027950 between mem and trees, .bss
  0x10031234 between mem and vfs)`) and when the sections disagree, which one placed it.
- The per-target fact: `dcp link` lists, per unit, the functions and data the target's view of its units defines
  that the target's image has no address of (`unaddressed`; a datum another declaration maps is not counted). It is
  the measure of what the target's compile holds beyond its image; after a link, `kept` lists those functions the
  link holds (something of ours references them: code the image does not have, a fault `dcp check` names), and
  `dropped` the functions with an address that /OPT:REF discarded.
- `dcp --target NAME layout shared` finds the functions of the sources that the target holds byte for byte (by the
  objects the default target was built from) and, with `--write`, adds their `NAME:0xADDR` addresses: the start of a
  second target's layout. A function whose bytes lie at several places (or a place several functions' bytes fit) is
  decided by a placed caller's call or, when exactly one place lies between its placed neighbours in the unit order,
  by that order; `-v` lists each one still ambiguous: the places, the candidates, why they tie and the facts that
  bear on each (its neighbours, its callers). The files searched are the other target's units.

On another machine, `decompanion.local.toml` (not committed) gives that machine's directories:

```toml
[paths]
game = "D:/Games/Game"
ninja = "D:/Tools/ninja.exe"
```

## Development

```
cargo test --release                          # the unit and command tests (a few seconds)
set DCP_VC6=C:/Tools/MSVC600 & set DCP_NINJA=C:/Tools/ninja.exe & cargo test --release -- --ignored   # also the end-to-end tests (VC6, Ninja)
```

`AGENTS.md` states the design principles: one binary, every command fast, VC6 / PE / x86 solved directly.

## License

MIT, see [LICENSE](LICENSE).
