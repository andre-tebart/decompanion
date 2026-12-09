# dcp (Zig)

`dcp` is a tool for byte-matching decompilation of 32-bit x86 Windows programs built with **Visual C++ 6**: you
rewrite a program in C until the original toolchain turns your sources back into the original's exact bytes. dcp
compares what your build makes with the original, item by item, and says what still needs matching, how far the
project is and where an item differs.

The build is yours (CMake + Ninja, or a build.ninja written by hand); dcp reads it through Ninja and never writes
it. What is where in the original is a plain text file per target, the address table. Nothing else is state: dcp
keeps no database and runs no daemon.

## Build and install

Zig 0.18.0-dev.1385+f20d3fbca (the version `build.zig.zon` names). Zydis 4.1.1 and Zycore are fetched and compiled
by the build; no libc, no other dependency.

```
cd zig
zig build -Doptimize=ReleaseFast --prefix %USERPROFILE%\.local     # installs %USERPROFILE%\.local\bin\dcp.exe
```

`--prefix` names the directory whose `bin\` receives `dcp.exe` (and its `.pdb`); choose one on the PATH. Another
name for the binary, to keep it beside a `dcp` already on the PATH (the Rust dcp during the switch):

```
zig build -Doptimize=ReleaseFast -Dname=dcpz --prefix %USERPROFILE%\.local    # dcpz.exe
```

Tests:

```
zig build test                         # the unit tests (well under a second once built)
set DCP_VC6=C:/Tools/MSVC600-SP5PP-qsort
set DCP_NINJA=C:/path/to/ninja.exe
zig build e2e                          # the end-to-end test: a tiny VC6 project driven through the binary (~1 s)
```

With `DCP_VC6` and `DCP_NINJA` set, `zig build test` runs the end-to-end test too. `DCP_XCHECK_ROOT` (with
`DCP_XCHECK_DCP`, the Rust dcp) turns on the cross-check of the readers and the comparison against the Rust dcp on a
real project (src/xcheck.zig).

## A project

A project is a directory with `decompanion.toml` (dcp finds it from the current directory upwards, or `--root
DIR`), the client's build, the address tables `addrs/<target>.txt` and the guard's lists `matched/<target>.txt`.
dcp's own files go to `build/dcp/` (or `DCP_WORK`): the cached Ninja answers, replayed links, try's scratch
copies, the result cache. All of it can be deleted at any time.

### decompanion.toml

dcp reads this subset; every other table (and every key of them) is skipped, so a file the Rust dcp also reads
works unchanged:

```toml
[build]
dir = "build-cmake"          # where build.ninja is (project-relative or absolute)
ninja = "{ninja}"            # default: ninja on the PATH
# command = ["cmake", "--build", "build-cmake"]   # what `dcp build` runs (default: <ninja> -C <dir> -k 0)

[[target]]                   # one table per binary; the first is the default target
name = "exe"                 # default: the binary's stem
path = "{game}/GildeGold.exe"            # the original
sha256 = "d6f20fda..."       # optional: the image is equal when its sha256 is this one
output = "GildeGold.exe"     # the build's output that is this target's image (default: the binary's file name)

[paths]                      # directories outside the project: `{name}` above stands for one
game = "C:/Program Files/GOG Galaxy/Games/The Guild Gold"
ninja = "C:/Tools/ninja.exe"
```

`decompanion.local.toml` beside it (not committed) holds one machine's `[paths]` and overrides those of
`decompanion.toml`. An unknown key in `[build]` or `[[target]]` is an error that names the known ones.

What dcp reads from the build (`ninja -t compdb`, `ninja -t commands <output>`; cached until build.ninja or a file
it includes changes): per target the link (LINK.EXE's words, its directory, the variables set before it such as
`LNKCRT_TIME`), its objects in link order, the /MAP file; per object its compile (command, directory, source).
A replay (a compile in `dcp try`, a link when the build writes no /MAP) runs the build's own command text with
only the output words replaced.

### The address table: addrs/&lt;target&gt;.txt

What is where in the original, by the name of our link: one line per item, ascending addresses.

```
# exe: the original's address of each function and datum, by our link's name
0x00401000 util_Hash
0x00401040 util_BaseName
0x005f9004 vfs:gz_magic
```

- The name is the symbol's name in our link's /MAP without its C decoration (`_adler32`, `_f@8`, `@f@8` ->
  `adler32`, `f`); a C++ name stays decorated. A static that two units define is written `unit:name` (the unit:
  its source file's stem).
- Whether an item is a function or data is the map's to say; its extent is our object's.
- Library symbols (a CRT function, an import's thunk) may have entries too: they are compared against their archive
  member, or byte for byte where no member is read.
- Not listed: what the original does not hold (a function /OPT:REF removed) and names for parts of another datum
  (the container's entry covers their bytes). `#` starts a comment; the order and unique names are checked.

The table is edited by hand (or by a script); sources carry no address comments for dcp.

### The guard: matched/&lt;target&gt;.txt

The items that were byte when `dcp check --update` wrote the list, one `0x<address> <name>` per line. `dcp check`
and `dcp build` fail when one of them is no longer byte (a regression); new byte items are reported, and
`dcp check --update` takes them in. Commit the list with the work that made the items byte.

## What dcp says about an item

Each table entry is an item, in one of four states:

- `byte`: over our extent at the table's address, every byte no relocation of ours rewrites equals the original's,
  every relocated field refers to the same thing (through the table: our target's item and offset against the
  original's field; a string literal or other unnamed data by its bytes), base relocations where the original has
  them (a DLL), and the item neither outgrows its room nor is shorter than the original's function.
- `draft`: placed, but some bytes differ: `differing` counts them, `first` is the first differing offset, `grow`
  our size less the original's.
- `missing`: no symbol of our link has the name.
- `unplaced`: our link has it, but its address in our image is not known (a static nothing placed refers to).

Library code no entry names is compared at its own address (`libcode`). Coverage: per section of the original, the
bytes items, library code and unnamed data cover; the rest are gaps by class (`directory:<name>`, `fill`, `zero`,
`other`).

## Commands

`dcp [--root DIR] <command> [target] ...`: the target is the first `[[target]]` unless named. Output is plain
lines, addresses `0x%08x`; a command that finds something wrong exits 1 with the reason on standard output.

### dcp build

Runs the build's command, names each failed unit with its compiler output (Ninja's `FAILED:` blocks), then per
target the status line and the guard. Exit 1 when the build fails or an item of matched/ fell.

```
$ dcp build
build: ninja -C build-cmake -k 0  exit=0  ms=2140
exe: image=equal byte=7376/7376 (functions 4666/4666, data 1761/1761, library 949/949) draft=0 missing=0 unplaced=0
exe: check ok: 0 of 7376 listed items fell, 0 new byte items
```

### dcp status [target] [--time]

Progress: the image (equal or not, its sha256, the headers), the items by state as counts and bytes (all, the
sources' functions and data, library entries), library code, and per section of the original what covers its bytes.

```
$ dcp status tiny
target=tiny image=differs sha256=358634dc... headers=equal
items     count=7 byte=6 draft=1 missing=0 unplaced=0
items     bytes=118 byte=102 draft=16 missing=0 unplaced=0
functions count=5 byte=4 draft=1 missing=0 unplaced=0
...
libcode   count=0 bytes=0 differ=0 differing=0
section .text    va=0x10001000 size=96 item=96 library=0 literal=0 directory=0 fill=0 zero=0 other=0
```

### dcp list [target] [--state S] [--unit U] [--by diff]

What still needs matching: one line per item, `state address name size differing unit` (a draft's first difference
and size difference after them). `--state byte|draft|missing|unplaced`, `--unit` (the source file's stem),
`--by diff` sorts by the differing bytes, largest first.

```
$ dcp list --state draft
draft 0x10001010 scale 16 1 a first=+0x6
```

### dcp uncovered [target] [--kind K]

The original's ranges no item, library code or unnamed data covers: `lo hi size section class`.
`--kind fill|zero|other|directory|directory:<name>`.

```
$ dcp uncovered exe --kind fill
0x0047d5f2 0x0047d600 14 .text fill
```

### dcp diff [target] &lt;name|0xaddr&gt; [--context N]

One item side by side. A function: our instructions against the original's, aligned; `  +ours +orig  text` equal,
`- +ours  text` ours only, `+ +orig  text` the original's only; references read as names on both sides (`imp:Sleep`,
`name+0x10`, `"text"`). Data: 16-byte rows, ours | the original's, differing rows marked `!`. `--context N` shows N
lines around each difference.

```
$ dcp diff scale
draft 0x10001010 scale  ours=0x10001010 size=16 room=16 differing=1 first=+0x6 unit=a
  +0x0000 +0x0000  mov eax, dword ptr [esp + 4]
- +0x0004          lea eax, [eax + eax*4]
+         +0x0004  lea eax, [eax + eax*2]
  +0x0007 +0x0007  ret
```

### dcp try [target] &lt;name&gt; &lt;variants file&gt; [--apply N]

Variants of a function compiled in parallel, each in a scratch copy of its unit (its compile replayed, `#line`
keeping `__FILE__`), and judged from the object against the original, without a link. The file holds sections that
each start with `//-- <label>` and are the function's whole new definition; text before the first marker is
ignored. Nothing in the tree changes; `--apply N` writes variant N into the unit's source.

```
$ cat variants.c
//-- three
int scale(int x)
{
    return x * 3;
}
//-- five
int scale(int x)
{
    return x * 5;
}
$ dcp try scale variants.c
try tiny 0x10001010 scale unit=a variants=2  (the build's: draft differing=1)
1 three: byte differing=0 size=16  (45 ms)
2 five: draft differing=1 size=16 first=+0x6  (45 ms)
$ dcp try scale variants.c --apply 1
applied variant 1 three to src/a.c
```

The definition is found by a plain scan of the unit's text; two definitions of the name (an `#if` with two
versions) are reported, not guessed.

### dcp check [target] [--update]

The guard (every target unless one is named): the status line, each item of matched/&lt;target&gt;.txt that is no
longer byte (exit 1), the new byte items. `--update` rewrites the lists from the items byte now.

```
$ dcp check
tiny: image=differs byte=6/7 (functions 4/5, data 2/2, library 0/0) draft=1 missing=0 unplaced=0
  fallen 0x10001010 scale: draft differing=1 first=+0x6
tiny: check FAILED: 1 of 7 listed items fell, 0 new byte items
```

### Build introspection

```
dcp model                          # per target: image, map, link directory and linker, LINK's variables, the units
dcp replay exe bio [file]          # the unit's compile replayed (with the text of `file`): same object as the build's?
dcp map exe                        # the /MAP in use (the build's, else the link replayed with /MAP): counts
```

### Readers

```
dcp dump-pe <image>                # headers, sections, directories, imports, exports, relocations
dcp dump-obj <obj>                 # sections, symbols, relocations by type
dcp disasm <image> <addr> [count]  # instructions from an address
dcp disasm-obj <obj> <symbol>      # a function of an object, its relocations named
```

## Speed

A read command answers in a few milliseconds: `status`, `list`, `uncovered` and `check` read the comparison's
outcome from `build/dcp/<target>.result` while every input is unchanged (dcp itself, the original, our image and
map, the address table, every object, the archives the members came from: their sizes and times, read per
directory as Ninja reads them); any other run compares (about 15 ms for 7,400 items over 190 objects, in parallel)
and writes it. `diff` and `try` compare only the item they show.

The output may go to a console, a file or any pipe (Git Bash's included); a reader that stops early (`| head`) ends
the output quietly and the command keeps its exit code.
