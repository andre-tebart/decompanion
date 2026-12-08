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
- **Matching**: compiles each unit with the original toolchain and grades every function: byte (its bytes and
  every reference match the original's) or draft; `asmdiff`, `diffclass` and `frame` show why a function differs, `try` compiles variants.
- **The gate**: `dcp check` builds, links the whole program and fails on errors and on any grade that fell below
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
- **Ghidra** 12 with JDK 21, for drafts (optional)
- **LLVM** (libclang), for `dcp lint` (optional)
- the platform SDKs your target used (DirectX and the like), as the toolchain declaration names them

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
dcp init mygame "C:/Games/Game/Game.exe"   # a git repository around the binary; it declares nothing
cd mygame
dcp setup                                   # runs every rule, the analyzer's export, prints the open obligations
dcp findings --category obligation          # the open decisions again, each with its evidence
dcp progress                                # how far the project is
```

Every decision (compiler, linker, flags, library archives, analyzer) is an obligation, a finding of the category
`obligation` with the evidence for it; you make it with a reason:

```
dcp toolchain declare compiler="cl 12.00.9044" linker="link 6.00.8447" cflags="/O2 /Gy" root=C:/Tools/MSVC600 --why "the Rich header: ..."
dcp libs declare LIBC.LIB --why "no MSVCRT import; LIBC places 157 members"
```

A target with resources builds them from a resource script: `dcp setup` (or `dcp resources extract`) checks the
binary's sha256 and writes its opaque assets (icons, cursors, bitmaps, raw data) into `build/res/<target>/`, which
is not committed; `--rc` drafts the script once:

```
dcp resources extract --rc                  # writes res/<target>.rc when none is there yet, else prints the draft
```

Commit the script, declare it (`resources = ["res/game.rc"]`) and `dcp link` runs RC on it and links the `.res`.

Then the work is layout (`dcp layout units`, `dcp unit new`, `dcp draft ADDR`) and matching (`dcp build`,
`dcp grade`, `dcp asmdiff NAME`, `dcp try`), with `dcp check` as the gate before each commit. `dcp <command> -h`
describes each command.

`dcp build` ends with the full link when the toolchain is there, and names the gate's errors of the linked image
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
[target]
name = "game"                      # the store's name and the ledgers' first column (default: the binary's stem)
path = "{game}/Game.exe"
sha256 = "..."                     # written by dcp init
compiler = "cl 12.00.9044"
linker = "link 6.00.8447"
cflags = ["/O2", "/Gy"]
archives = ["{toolchain.root}/VC98/Lib/LIBC.LIB"]
resources = ["res/game.rc"]        # the resource scripts RC compiles for the link
import_defs = ["lib/mss32.def"]    # module definitions LIB /DEF makes import libraries of, for DLLs no SDK has
library_order = ["kernel32.lib", "ddraw.lib", "LIBC.LIB"]  # the libraries of the link in search order (see Libraries)
link_time = "0x3f7a867a"           # the link's time stamp, through the toolchain's LNKCRT_TIME (see Link time stamp)
kind = "gui"                       # gui, console or dll: LINK's /SUBSYSTEM:WINDOWS, /SUBSYSTEM:CONSOLE or /DLL (see The link line)
base = "0x400000"                  # the preferred load address: LINK's /BASE
exports_def = "src/server.def"     # a DLL's export module definition: LINK's /DEF (see Exports)
reason.compiler = "..."            # every declaration carries its reason

[toolchain]
root = "{msvc6}"
include_dirs = ["{dxsdk}/include"]
lib_dirs = ["{dxsdk}/lib"]

[analyzer]
root = "{ghidra}"

[paths]                            # the directories outside the project; `{name}` stands for one anywhere above
game = "C:/Games/Game"
msvc6 = "C:/Tools/MSVC600"
dxsdk = "C:/Tools/DXSDK61"
ghidra = "C:/Tools/ghidra_12.1.4_PUBLIC"
```

### The client's build (`[build]`)

A project that builds itself (CMake + Ninja, or a hand-written build.ninja) names its build instead of declaring
one. dcp reads it and never writes it:

```toml
[build]
dir = "build-cmake"                # the directory of build.ninja (project-relative or absolute; not build/)
ninja = "{ninja}"                  # default: ninja on PATH
# command = ["ninja", "-C", "build-cmake"]   # default: <ninja> -C <dir> -k 0

[[target]]
name = "exe"
path = "{game}/Game.exe"
sha256 = "..."
output = "GildeGold.exe"           # the build's output that is this target's image, as build.ninja names it
```

A target then has only name, path, sha256, output and reason; compiler, cflags, archives, library_order,
link_time, kind, base, exports_def, units and defines are the build's, and naming one is an error. `[toolchain]`
keeps include_dirs (the front end's view); its root is the one the build's CL.EXE lies under.

What dcp reads (`ninja -t compdb` and `ninja -t commands <output>`, cached in build/ninja.json until build.ninja or
a file it includes changes): each target's link line and the objects on it in order (its units, with the
compiled units no link names after them), each unit's compile command (a launcher before CL included), its /D
defines and /I directories (the front end's view of the target), the libraries in order (an archive of its own
or an import library), /DEF, /SUBSYSTEM or /DLL, /BASE, /MAP and the variables set before LINK.EXE (LNKCRT_TIME).

`dcp build` runs the build's command, takes each unit's object as the build left it (a failed unit's errors from
Ninja's `FAILED:` blocks), grades, and replays each target's link in build/link/<target>/ with /VERBOSE and /MAP
(they do not change the image): `note replay: the same bytes as the build's <output>` (else an error), then
`note image: the original's byte for byte` or the first difference. A trial compile (dcp try, grades of a
variant, listings, data trials) replays the unit's command byte for byte but for the object, the flags added
before the source and, for a scratch copy, the source (its directory first among /I; the copy's `#line 1` names
the unit's file, so `__FILE__` is spelled as the build's command line spells it when the build compiles relative
paths from the project root). What the image implies of the build (the units' order, the library search order)
dcp states as notes; the build's definition stays the client's.

### Resources

`resources` names the target's resource scripts (committed). The full link (`dcp link`, `dcp build`, `dcp check`)
runs the toolchain's `RC.EXE` (`Common/MSDev98/Bin`) on each in `build/res/<target>/`, with `/i` that directory
and the script's own, and links the `.res` files; LINK runs CVTRES. A script names its assets by file name:

```
LANGUAGE 7, 1
101 ICON "icon_101.ico"
```

The assets come from the binary only: `dcp resources extract` writes them after checking the declared sha256 (an
icon group as `icon_<name>.ico`, a cursor group as `cursor_<name>.cur`, a bitmap as `bitmap_<name>.bmp`, any other
binary resource as `<type>_<name>.bin`; `_<language>` when a name has several). An asset missing from
`build/res/<target>/` is a link error naming `dcp resources extract`. Dialogs, menus, string tables and version
information are written in the script as text; the draft lists them as comments. The link report compares the
linked `.rsrc` block with the binary's, the data entries taken relative to the block: `resources: the image's`
means byte for byte.

### Import libraries

The libraries of the link are the declared ones (see Libraries); the binary's import directory adds none. A library
provides a DLL when its file name is the DLL's (KERNEL32.dll: `kernel32.lib`) or its first linker member names the
DLL's import descriptor; it links unchanged. A DLL the binary imports that no declared library provides is the open
obligation `libs.imports` (`KERNEL32.dll: kernel32.lib in the library directories (C:/sdk/Lib/KERNEL32.LIB), not
declared`), and once a source references one of its imports, an error of the link per DLL: `no declared library
provides KERNEL32.dll (2 unresolved import symbol(s): __imp__Sleep@4, ...): name kernel32.lib in library_order (the
library directories hold C:/sdk/Lib/KERNEL32.LIB)`. After the link the report compares our import directory with
the binary's: `import directory: the image's (10 DLLs in its descriptor order)`, else the DLLs only one side has and
the descriptor order of the common ones, then each DLL's address table and imports (`imports of KERNEL32.dll: only
the image's: lstrlenA`).

The hints the linked hint/name table carries are the library's. The link report compares them with the binary's,
per DLL (`import hints of KERNEL32.dll (...KERNEL32.LIB): 72 of 160 the image's; ours/the image's: Sleep 662/839,
...`): they tell which SDK's libraries the original was linked with. `dcp libs hints DIR...` reads the import
libraries under the directories (a Platform SDK's or a DirectX SDK's `Lib`) and lists, per DLL, which ones carry
the binary's hints for how many of its imports, the most first; name the one that fits in `library_order` (its
directory in `lib_dirs`, or the archive in `archives`), with the reasons.

A DLL no SDK has (a third-party one) gets a module definition, committed like a resource script:

```
dcp libs def mss32.dll                     # writes lib/mss32.def when none is there yet, else prints the draft
```

Declare it (`import_defs = ["lib/mss32.def"]`, `reason.import_defs = "..."`, and `mss32.lib` in `library_order` when
the target declares one); the link runs the toolchain's `LIB /DEF:lib/mss32.def /MACHINE:IX86 /OUT:mss32.lib` in
`build/implib/<target>/` and links that library. What VC6 LIB makes of an entry: `NAME` is the symbol `_NAME` importing `NAME` (name type NOPREFIX; LIB writes no other for
an import by name, so `_f@4` is the symbol `__f@4` importing `_f@4`); `NAME @N` imports by ordinal N; the hint of
`NAME` is its index among the file's names sorted byte by byte (NONAME entries left out). A definition therefore
gives the DLL's own hints only when it lists the DLL's whole export name table.

### Data libraries

The declared archives that are no import library link unchanged. A member that holds COMDAT data only (a GUID
library's `dxguid.obj`) is compared after the link with the data the binary holds: `data of strmiids.lib
(strmiids.obj): 7 of the image's 7 linked, 1 at the image's addresses, 6 in the image's order; first out of order:
CLSID_FilgraphManager at 0x5eeef0 (the image's 0x5eef40); the member's section order is the image's with
CLSID_FilterGraph for CLSID_FilgraphManager (the same bytes); Rich 28.9178 the image's`. LINK places the data of one
object in its section order, so the binary's order comes from the objects that define the data: the names the
sources reference (two names of the same bytes are two sections), the build of the library (its Rich entry against
the binary's), or a unit of ours that defines them in the binary's order (INITGUID / DEFINE_GUID: VC6 places a
unit's data in definition order). `the image's N at the image's addresses` means placed as in the binary.

### Libraries

The libraries on the link line come from declarations only: `library_order = [...]` with `reason.library_order`
names the libraries of the link (file names, import libraries and archives mixed, case-insensitive) in their search
order. Each name is, in this order: the import library of a declared module definition of that stem (`import_defs`),
a declared archive of that name (`archives`), the first library of that name in `libs/`, `[toolchain] lib_dirs` and
`VC98/Lib`. Without `library_order` the link has the module definitions' import libraries by file name, then the
declared archives in declaration order (`library order: not declared (library_order), ...`), and nothing of the
library directories. LINK itself adds the default libraries the objects name (`/DEFAULTLIB`: `LIBC.LIB`,
`OLDNAMES.LIB` of the CRT) from the same directories. A name that resolves to no library, a name twice, a declared
archive or module definition the order does not name, and a file name both a module definition and an archive make
are link errors.

LINK searches the libraries in command-line order, and that order shows in the binary: the import directory holds
the DLLs' descriptors in the order LINK searched their import libraries, library code and data lie in search order,
and the Rich header lists the comp ids in reverse order of the first object that carried each. Import libraries
declared against the import directory's descriptor order (the import directory would not be the binary's) are a
link error.

The binary's facts are a note, never the link line: the chains each source shows (the import directory, every
section's first contributions of placed members, import thunks and library units, the Rich header's comp ids only
one library carries), the ones our order goes against, and an order that holds them all, to paste:
`library order of the image: .text: dinput.lib < mss32.lib < ddraw.lib < libc.lib; Rich: dxguid.lib < ddraw.lib;
import directory: kernel32.lib < user32.lib < ...; ours against Rich (ddraw.lib before dxguid.lib); it gives
library_order = ["kernel32.lib", ...]`. Where the chains say nothing the proposal keeps the order used. The proposal
holds the import libraries of the binary's DLLs no declared library provides as well (`(with kernel32.lib, ...: the
import libraries of the image's DLLs no declared library provides)`), so a project without `library_order` can paste
it whole.

After the link, when our Rich entries are the binary's in another order, the report names the order the binary's
Rich header implies for the libraries with a comp id of their own: `Rich order: ours ...; the image's ...; read
backwards as LINK's load order, the comp ids only one library carries give the image's search order mss32.lib <
dxguid.lib < ddraw.lib < strmiids.lib (ours: ...): library_order can declare it`.

### The link line

LINK gets `/OPT:REF /OPT:ICF /MAP /VERBOSE`, the declared `kind` (`gui`: `/SUBSYSTEM:WINDOWS`, `console`:
`/SUBSYSTEM:CONSOLE`, `dll`: `/DLL`), the declared `base` (`/BASE`), the declared `exports_def` (`/DEF`), the
objects and the libraries; each declaration with its reason (`reason.kind`, ...). Nothing of the link line comes from
the binary: without `kind` LINK picks the subsystem from the entry it finds, without `base` it takes its default. No
other option goes to LINK (`/STACK`, `/HEAP`, `/FIXED`, `/ENTRY`, `/VERSION` stay LINK's defaults). The report's
header note names the declaration for a field one sets: `header: 3 of 1024 bytes differ: ImageBase (ours 0x400000,
the image's 0x10000000: base = "0x10000000" declares it), Subsystem (...: kind = "gui" declares it)`.

The CRT start-up calls the user entry by its name (`WinMainCRTStartup` calls `WinMain`, `mainCRTStartup` `main`,
`_DllMainCRTStartup` `DllMain`): the sources name the function at the binary's user entry so. dcp writes no stub
that calls it under another name (a stub is code the original does not have); another name is a link error:
`the CRT start-up calls WinMain; the function at the image's 0x0053ccf0 is named main_Unk53ccf0 in the sources: name
it WinMain (dcp rename main_Unk53ccf0 WinMain)`. An unresolved name the binary gives a function the sources name
otherwise is in the link's `renames` class.

`/OPT:REF` drops what nothing references, the functions of the sources included: dcp passes no `/INCLUDE`. A
function with an address of the binary that our link drops (LINK's `/VERBOSE` log: `Discarded _f from <object>`) is
listed under `dropped=N`: `f  (0x00401000, unit net: /OPT:REF discarded it, nothing of ours references it; the
original's link kept it, so something of the original references it that the sources lack)`. The original's link
kept it, so the reference is missing from the sources (a caller without a source yet, a function pointer in data
not defined yet, a call written another way). Once no name is `undrafted` a dropped function fails `dcp check`
(`link:dropped=N`). Its grade is its object's, as before; it has no address in the linked image (the link map,
`dcp run`'s symbols). A function the original's link dropped too has no address: `/* removed by /OPT:REF: ... */`.

### Exports

A DLL's exports come from a committed module definition, declared as `exports_def` with `reason.exports_def`; the
link passes it to LINK as `/DEF`. A binary with exports and no `exports_def` is a link error and the open
obligation `link.exports`. `dcp exports def` drafts it from the binary's export table (LIBRARY, each export by
ordinal: `NAME @N`, `NAME=SYMBOL @N` when the sources name the function otherwise, `SYMBOL @N NONAME`, `DATA`, a
forwarder `NAME = DLL.F @N`), written to the declared file (else `src/<target>.def`) when none is there yet, else
printed. An export whose function has no source yet stays an unresolved name of the `undrafted` class. The report
compares the linked export table with the binary's: `exports: the image's (3: names, ordinals, functions)`, else
what differs (`exports: 3 (the image's 3): 1 only the image's: #3; 2 another ordinal: Init @2 (the image's @1), ...`).

### Aliases

dcp generates no object: a datum the sources name twice (two `extern` names with one address comment) leaves the
name no object defines unresolved, in the link's `aliases` class (`_xW  ->  x  (0x...; one name per datum: dcp rename
xW x, or a view #define xW (*(T *)&x))`). One name per datum in the sources (`dcp rename`) or a view, which is a
macro and no symbol, resolves it.

### Link time stamp

LINK 6 stamps the file header's TimeDateStamp with `time(NULL)`, the clock, and has no option for it. The
toolchain contract: when the toolchain's `VC98/Bin/LINK.EXE` imports `time` from `LNKCRT.dll` (the patched LINK's
CRT beside it) and that `LNKCRT.dll` exports `time` from its own code (not the forwarder `msvcrt.time`), its
`time()` returns the environment variable `LNKCRT_TIME` when set (`0x` hex or decimal seconds since 1970), else
the clock. The state it removes: the clock. Declare `link_time = "0x3f7a867a"` with `reason.link_time` (the
binary's file header); the link runs LINK with `LNKCRT_TIME` set to it. A toolchain that cannot honour it is a link
error naming what it lacks (`LNKCRT.dll forwards time to msvcrt.time: ...`). dcp never passes its own environment's
`LNKCRT_TIME` to a tool.

The report compares the linked image's headers (the DOS header and stub, the Rich header, the PE file and optional
headers, the section table: the bytes up to SizeOfHeaders) with the binary's: `header: the image's (1024 bytes byte
for byte)`, else the fields that differ (`header: 6 of 1024 bytes differ: Rich entry order, TimeDateStamp (ours
0x675a1b2c, the image's 0x3f7a867a)`).

### Several binaries from one source tree

A project can hold more than one target: the binaries that were built from the same sources (a game's executable,
its server DLL, a second build of the executable). `dcp target add NAME PATH` appends a `[[target]]` table; the
single `[target]` table becomes the first of the list and stays the default target.

```toml
[[target]]
name = "exe"                       # the default target: the first of the list
path = "{game}/Game.exe"
...

[[target]]
name = "server"
path = "{game}/server/server.dll"
...                                # its own compiler, linker, cflags, archives, resources, each with its reason
```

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
  units hold its file and whose view of the file (its `#if`) holds it.
- A target declares its units, source files in its link order, and the macros its compiles define besides
  `DCP_TARGET_<name>`:

  ```toml
  [[target]]
  name = "server"
  ...
  units = ["src/adler32.c", "src/srv/ai.c", "src/gs.c", "src/net.c"]
  defines = ["SERVER"]
  reason.units = "the server's objects in its image's order: ..."
  reason.defines = "the original's #ifdef SERVER"
  ```

  Every listed unit is compiled with the target's flags (`cflags`, `[[toolchain.unit]]`) and defines and linked, in
  that order; LINK's /OPT:REF drops what nothing references. A unit's name is its file's stem, distinct among one
  target's units. Each target reads each of its files as its compile does: functions, data, address comments and
  names all come from that target's view. Without `units` a target's units are the files `src/<unit>.c` holding a
  function or a datum with an address of it, in the order of their least function address: a single-target project,
  and the default target of most, needs no declaration. A file another target's `units` names is one of those only
  by such an address: a unit of that target whose code /OPT:REF removed entirely (no address anywhere) stays out of
  the targets that do not declare it.
- The declared units are the target's object order for the layout checks too. L3 (the literals of a data section
  follow the object order) judges a literal by the unit that defines it in the sources: a datum with an address that
  holds it (`char fmt[] = "...";`), else the unit whose object contributes the copy LINK places there: a pooled
  literal (`??_C@`, /Gf, which VC6's /O1 and /O2 imply) is one copy, the first object's in the order, even when only
  another unit's function references it; an object's own literal (`$SG`, no /Gf) is its copy, the k-th of the
  image's literals of those bytes the k-th copy in the order. Else (no object yet, or the counts differ) its first
  user's unit. A literal whose slot lies apart from its user's code is a unit at that slot that holds it (a unit
  whose code /OPT:REF removed entirely owns its literals at its place, a function dropped that uses the same string,
  or a datum), not an exception.
- `dcp --target NAME link` notes the `units = [...]` line the image proposes (the units whose code or data the image
  holds, by the address comments, in its order, each with its evidence: `code` at its first function, `data` for a
  unit of data only), a declared unit the image shows no trace of, and a unit the image holds that the declaration
  does not name. A unit of data only (its code all removed by /OPT:REF) is placed by where its data lies among the
  code units' data, per section: its data with an address, and the image's literals its object holds (a code unit's
  literals by their first user). The evidence names each section's place (`src/net.c data 0x10027950 (.data
  0x10027950 between mem and trees, .bss 0x10031234 between mem and vfs)`) and when the sections disagree, which
  one placed it; a unit no section of whose data lies among the code units' follows them all.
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
  bear on each (its neighbours, its callers). The files searched are the other target's units (its declared `units`,
  else every `src/<unit>.c`); with declared `units` of the target, a file they do not name is not searched.

On another machine, `decompanion.local.toml` (not committed) gives that machine's directories:

```toml
[paths]
game = "D:/Games/Game"
msvc6 = "D:/VC6"
```

## Development

```
cargo test --release                          # the unit and command tests (a few seconds)
set DCP_VC6=C:/Tools/MSVC600 & cargo test --release -- --ignored      # also the end-to-end tests that need VC6
```

`AGENTS.md` states the design principles: one binary, every command fast, VC6 / PE / x86 solved directly.

## License

MIT, see [LICENSE](LICENSE).
