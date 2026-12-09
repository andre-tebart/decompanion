# Switching gildegold from the Rust dcp to the Zig dcp

The plan, step by step, for gildegold's main with the unmerged branch `cmake-build` (351e9d82: CMakeLists.txt,
cmake/vc6*.cmake, tools/build/*, decompanion.toml with `[build]`). Commands are for Git Bash from the project root
unless said otherwise. `DCP_SRC` is the decompanion checkout.

```
DCP_SRC=C:/Users/andre/Documents/decompanion
```

The plan was rehearsed on the throwaway clone gildegold-cmake-spike; what each step showed there is at the end.

## 0. Before: the state that goes in

- `git status --porcelain` is empty on main; the Rust dcp (`dcp` on the PATH, `~/.cargo/bin/dcp.exe`) works on the
  project (`dcp progress`): its store (`build/exe.sqlite`, `build/server.sqlite`) is what the address tables are
  generated from in step 4.
- Stop the Rust dcp's daemon: `dcp serve --stop` (the migration runs it with `DCP_NO_DAEMON=1`).

## 1. Install the Zig dcp beside the Rust one

```
cd $DCP_SRC/zig
zig build -Doptimize=ReleaseFast -Dname=dcpz --prefix ~/.local      # ~/.local/bin/dcpz.exe
zig build e2e                                                        # with DCP_VC6 and DCP_NINJA set: e2e: ok
```

During the switch `dcp` is still the Rust binary and `dcpz` the Zig one (step 9 swaps them).

## 2. Merge cmake-build

```
git merge --no-ff cmake-build
```

It brings CMakeLists.txt, cmake/vc6.cmake, cmake/vc6-rules.cmake, tools/build/ and decompanion.toml's new
`[build]` (`dir = "build-cmake"`, `ninja = "{ninja}"`), `[[target]]` tables reduced to name / path / sha256 / output
and `[paths] ninja`. If the branch does not ignore the build directory yet, add `/build-cmake/` to .gitignore in the
merge commit.

Configure and build once (CMake's own command; dcp reads the result). CMake and Ninja are WinLibs' (not on the
PATH):

```
W=~/AppData/Local/Microsoft/WinGet/Packages/BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe/mingw64/bin
"$W/cmake.exe" -G Ninja -B build-cmake --toolchain cmake/vc6.cmake -DCMAKE_MAKE_PROGRAM="$W/ninja.exe"
dcpz build
```

`dcpz build` runs `ninja -C build-cmake -k 0`; with no address table yet it prints per target
`exe: image=equal byte=0/0 ...` and `exe: no matched/exe.txt (dcp check --update writes it)`. `image=equal` for
both targets is the precondition of step 4 (the tables' library entries are then taken at our addresses).

## 3. decompanion.toml: what the Zig dcp reads

The Zig dcp reads `[build]`, `[[target]]` (name, path, sha256, output) and `[paths]`; it skips every other table.
An unknown key inside `[build]` or `[[target]]` is an error, so the cmake-build version (no compiler, cflags,
archives, ... in the targets) is required. The other tables are the Rust dcp's:

- `[sources]`, `[analyzer]`, `[toolchain]`: the Rust dcp's scan, Ghidra drafts and lint. Remove them in
  step 8 (the Rust dcp reads them in step 4).
- `[[variant]]`, `[[setup]]`, `[[run]]`: the Rust dcp's `dcp run play` (running the game in a window with frame
  dumps). The Zig dcp has no `run`: keep them while the Rust dcp is kept for that (open decision, below), else
  remove them with the others.
- The header comment (dcp init's text: obligations, `dcp toolchain declare`) is replaced by:

  ```toml
  # decompanion project: gildegold. The build is the client's: CMakeLists.txt + Ninja in build-cmake/
  # (cmake -G Ninja -B build-cmake --toolchain cmake/vc6.cmake). dcp reads it through Ninja and compares the images
  # with the originals item by item: addrs/<target>.txt says what is where in the original, matched/<target>.txt
  # is the regression guard (dcp check).
  ```

## 4. The address tables from the Rust dcp's knowledge

```
python -I $DCP_SRC/zig/tools/addrs_from_rust.py ~/.cargo/bin/dcp.exe ~/.local/bin/dcpz.exe . exe server
```

It writes `addrs/exe.txt` and `addrs/server.txt`: every function (`dcp functions --json`), every datum the Rust
store knows from the sources' address comments, the library symbols of our map at our addresses (the images are
equal), names two units define as `unit:name`; entries no symbol of our link has (a common /OPT:REF dropped) are
dropped. It prints one line per target:

```
exe: 7376 entries (1 qualified), 949 library symbols (our addresses: the image is equal; 0 ambiguous names skipped), 0 not in our link (or unplaceable) dropped
```

## 5. The guard

```
dcpz check --update        # matched/exe.txt, matched/server.txt: the items byte now
dcpz check                 # exe: check ok ..., server: check ok ...; exit 0
```

## 6. Verify

```
dcpz status exe            # target=exe image=equal ... headers=equal; items count=N byte=N
dcpz status server         # target=server image=equal ...
dcpz list exe --state draft; dcpz list server --state draft      # nothing
dcpz uncovered exe --kind other | head                            # what no item covers (classed)
dcpz diff exe util_Hash    # every line `  +ours +orig  ...`
```

And `dcp try` on one function, its own text as one variant and a changed one as another, without `--apply`
(nothing in the tree is written):

```
V=$TEMP/v.c
{ echo '//-- as is'; sed -n '/^unsigned int util_Hash(/,/^}/p' src/bio.c
  echo '//-- plus one'; sed -n '/^unsigned int util_Hash(/,/^}/p' src/bio.c | sed 's/return ~crc;/return ~crc + 1;/'; } > $V
dcpz try exe util_Hash $V      # 1 as is: byte differing=0 ...  2 plus one: draft differing=3 first=+0x32
```

## 7. The agents' instructions

- CLAUDE.md: add the section below ("dcp").
- `.claude/skills/dcp-match-loop/`: remove. It drives the Rust dcp's commands (`functions`, `grade`, `asmdiff`,
  `diffclass`, `frame`, `journal`, `promote`, `unit split`, the `### label` / `<<< === >>>` variant format, `gate=ok`)
  for the last functions below byte; every function is byte now, and none of these commands exists in the Zig dcp.
- notes/vc6-quick.md and notes/vc6-matching.md: keep; add one line at the top of each:
  `The dcp commands named here are the Rust dcp's (until <date>); the Zig dcp's are in CLAUDE.md.`
- tools/: scripts that call the Rust dcp (`tools/target.py`, `tools/exe/*.py`, `tools/search/*.py`,
  `tools/sweep/*.py`, `tools/c2dag/*.py`) are the research tools of the matching phase; they keep working only
  with the Rust dcp. Keep them as history (README in tools/ or a line in CLAUDE.md says so).

The CLAUDE.md section:

```markdown
## dcp

The build is CMake + Ninja (`cmake -G Ninja -B build-cmake --toolchain cmake/vc6.cmake`, then `dcp build`). dcp
compares the built images with the originals item by item; every command runs from the project root, prints plain
lines (addresses `0x%08x`) and exits 1 when something is wrong.

- `dcp build`: runs the build (`ninja -C build-cmake -k 0`), names each failed unit with its compiler output, then
  per target the status line and the guard. It must exit 0 before every commit.
- `dcp status [exe|server]`: the image (equal or not, sha256, headers), the items by state, coverage per section.
- `dcp list [exe|server] [--state draft|missing|unplaced] [--unit U] [--by diff]`: what still needs matching.
- `dcp diff [exe|server] NAME|0xADDR [--context N]`: one item side by side with the original.
- `dcp try [exe|server] NAME FILE [--apply N]`: variants of one function, compiled and judged without a link. FILE
  holds sections starting with `//-- label`, each the function's whole new definition. Write FILE outside the tree;
  `--apply N` writes variant N into the source, then `dcp build`.
- `dcp check [--update]`: the guard. `matched/<target>.txt` lists the items that must stay byte; `dcp check` fails
  when one fell. After making items byte (or adding new ones), `dcp check --update` and commit the lists with the
  work.
- `dcp uncovered [exe|server] [--kind K]`: the original's bytes no item covers.

What is where in the original: `addrs/<target>.txt`, one `0x%08x name` per line in address order (the name as our
link's map has it without C decoration; `unit:name` for a static two units define). A function or datum of the
original added to the sources gets its line there; one the original does not hold (reconstructed removed code, see
above) gets none. The address comments in the sources are for people; dcp does not read them.
Files: UTF-8 without BOM, LF. Never edit build/ or build-cmake/.
```

## 8. The Rust dcp's files in the project

| file | what it was | recommendation |
| --- | --- | --- |
| `decl/text.dcl`, `decl/data.dcl` | the Rust dcp's declarations: unit boundaries with their evidence, library units | remove; the evidence is in git history (CMakeLists.txt's comment names decl/text.dcl: reword it) |
| `ledger/grades.tsv`, `ledger/tiebreak.tsv` | grades baseline and declaration-set tie-breaks | remove: matched/ replaces the baseline |
| `ledger/journal.tsv` | what was tried per function (600 kB) | remove (history; `git show <commit>:ledger/journal.tsv`), or keep read-only as `notes/journal.tsv` |
| `names.log`, `claims.log` | rename log (1 MB), empty claims log | remove |
| `.dcp/`, `build/*.sqlite*`, `build/daemon*`, `build/cache`, ... | the Rust dcp's daemon and store (git-ignored) | delete locally once the Rust dcp is gone; the Zig dcp's files are `build/dcp/` |
| address comments `/* 0x401234, ... */` in src/ | the Rust dcp's source of addresses | keep: descriptions for people; addrs/ is authoritative (they may drift; a later cleanup can strip the address part) |

One commit after the merge: `dcp: the Zig dcp; addrs/ and matched/ replace the Rust dcp's state` (addrs/,
matched/, decompanion.toml, CLAUDE.md, the notes' first lines, the skill and the files above removed, CMakeLists.txt's
comment). Before it: `dcpz build` exits 0 and `dcpz check` says ok for both targets.

## 9. The switch

```
cargo uninstall dcp                                                   # ~/.cargo/bin/dcp.exe and dcp-bench.exe
cd $DCP_SRC/zig && zig build -Doptimize=ReleaseFast --prefix ~/.local # ~/.local/bin/dcp.exe
rm ~/.local/bin/dcpz.exe ~/.local/bin/dcpz.pdb
dcp check                                                            # in gildegold: ok
```

To keep the Rust dcp for `dcp run play` or the research tools, rename it instead of uninstalling:
`mv ~/.cargo/bin/dcp.exe ~/.cargo/bin/dcp-rust.exe` (it is then run as `dcp-rust`; the tools that call `dcp` need
it named so on their PATH).

## Rehearsal on gildegold-cmake-spike (2026-12-09)

The clone's HEAD b36b41f1 (gildegold's main when it was cloned) with cmake-build's files untracked in the tree.
Step 0: `git checkout -- decompanion.toml`, `rm -rf addrs matched build/dcp decompanion.toml.declared
build-cmake` (the earlier spike's leftovers; the cmake-build version of decompanion.toml saved first). No Rust
daemon ran. Then the plan as written:

1. `zig build -Doptimize=ReleaseFast -Dname=dcpz --prefix <scratch>`: dcpz.exe (installed to a scratch prefix, not
   ~/.local, to leave the machine as it was). `zig build e2e`: ok (0.9 s).
2. The merge: cmake-build's decompanion.toml copied back; the tree's .gitignore lacked `/build-cmake/` (added).
   CMake and Ninja are not on the PATH: they are WinLibs' (step 2 now names them). Configure 1.1 s;
   `dcpz build` 9.4 s from nothing: both images equal, `byte=0/0`, `no matched/...`, exit 0.
3. The header comment replaced; the Zig dcp reads the file with the Rust dcp's other tables in it.
4. `addrs_from_rust.py`: 4.7 s. exe: 7376 entries, 949 library symbols; server: 1117 entries, 624 library
   symbols, 1 entry not in our link dropped.
5. `dcpz check --update`: matched/exe.txt 7376, matched/server.txt 1116 byte items (both comparisons and their
   result caches written: 224 ms); `dcpz check`: ok, ok, exit 0 (5 ms).
6. exe: 7376/7376 byte, image equal, headers equal. server: image equal, 1116 of 1117 byte: `udp_Socket`
   (0x10026030, 16 bytes of .data of src/srv/udp.c) is `unplaced`: a static datum that no symbol of the map and no
   placed code locates in our image (udp's functions that use it are removed by /OPT:REF), so dcp cannot say where
   ours is; it is not in matched/server.txt. `dcpz diff exe util_Hash`: every line equal. `dcpz try exe util_Hash`:
   `1 as is: byte`, `2 plus one: draft differing=3 first=+0x32` (286 ms, the two compiles in parallel); the tree
   unchanged.
7. CLAUDE.md's section appended, the skill removed, the notes' first lines added.
8. decl/, ledger/, names.log, claims.log removed with `git rm`; CMakeLists.txt line 86 reworded (it named
   decl/text.dcl); `[sources]`, `[analyzer]`, `[toolchain]` removed from decompanion.toml (dcpz reads it unchanged).
   `dcpz build` afterwards: Ninja re-ran CMake (CMakeLists.txt changed), images equal, check ok.
   A regression on purpose (`return ~crc + 1;` in util_Hash): `dcpz build` exits 1 with
   `fallen 0x00401000 util_Hash: draft differing=3 first=+0x32` / `exe: check FAILED: 1 of 7376 listed items fell`;
   `git checkout -- src/bio.c`, `dcpz build`: ok again.
9. Not run: it changes the machine's installed binaries (the user's step).

Problems found and fixed on the way (in the Zig dcp, before the rehearsal): Git Bash pipes crashed or cut the output
(sys.zig's writer), and the read commands took 20-30 ms (now 6-8 ms; README.md, Speed).
