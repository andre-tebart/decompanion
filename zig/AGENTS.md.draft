decompanion is the tool for byte-matching decompilation of 32-bit x86 Windows PE images built with Visual C++ 6.

Core Design Principles:
- dcp answers three questions about a target, at any time: what still needs matching (`dcp list`), how far the
project is (`dcp status`), and where an item differs (`dcp diff`). Everything it says comes from comparing what the
client's build made with the original, item by item; it keeps no state of its own beyond caches that can be
deleted.
- What is where in the original is the project's address table, `addrs/<target>.txt`: one `<address> <name>` per
item, by the name of our link. At the start of a project the table is short; over time it names every function
and datum. Once the decompilation is finished, every item is byte and the image is the original's.
- dcp states contradictions it can see (an entry no symbol of our link has, an item that outgrows its room, a
reference that lands elsewhere) as facts about items; it never repairs them.
- The regression guard is `matched/<target>.txt`: the items byte when the client last ran `dcp check --update`.
`dcp check` and `dcp build` fail when one of them is no longer byte.
- It serves this one toolchain and image format: no plugin layers, traits or registries for alternatives that do not
exist. Solve the concrete VC6 / PE / x86 case directly.
- The build is the client's (CMake + Ninja, or a build.ninja by hand). dcp reads it through Ninja (`-t compdb`,
`-t commands`) and replays single commands of it byte for byte but for their outputs; it defines none of it and
never writes it.
- Everything is built from source, with no interventions. No byte of the target enters the build. No object, archive
or linked image is patched after the fact. No code is spliced in from another compile. The target is read to learn
what to aim for, never as material for the output. The exception is opaque binary assets: icons, bitmaps, cursors,
raw data resources. They are not committed. A setup step extracts them from the user's own copy of the target,
after checking its declared sha256, into the git-ignored build directory, and the build uses them unchanged as
inputs. What can be written as source is still committed as source: the resource script, dialogs, menus, string
tables. Every difference in output has one of two causes:
  1. The toolchain is deterministic and depends only on its inputs: the sources, their declaration order and counts,
  paths, flags, link order. Understand how the compiler or linker arrives at its output, and change the sources and
  the build's declared inputs until it emits the original's bytes.
  2. The output depends on state outside the inputs: the clock, the host's runtime (its qsort, its heap), temporary
  file names, memory left over from earlier work, a shared PDB, parallel processes. Patch the toolchain so that it
  behaves deterministically. The patched toolchain is part of the declared toolchain, and every patch states which
  state it removes and why.
- It states facts and offers queries; it does not prescribe a process. No work queues, no "what to do next":
clients (people, scripts, agents) choose what to tackle from `dcp list`, `dcp status` and `dcp diff`.

Core Tech Principles:
- Zig (the version build.zig.zon names), one binary `dcp`, no libc; Zydis (compiled by the build) decodes x86. The
core computes (pe, coff, lib, dis, map, addrs, compare, diff, trial), the command line parses and prints (main).
Windows I/O that std gets wrong for us (Git Bash's pipes) is ours, small and in one place (sys.zig).
- Speed is one main priority. Every command should be as optimized as possible without relying on complex caching
workarounds: do only the work the command needs, in parallel where it is independent. Advanced caching with special
invalidation logic is only ever accepted if we have exhausted all other simpler optimization options. There are two
caches, both plain and keyed by the stamps of their inputs: Ninja's answers (by build.ninja and its includes) and the
comparison's outcome (by every input file). Guideline: read commands under 10 ms warm; builds are the client's.
- Small and plain code: a module says in its header comment what it reads and what it decides; no abstraction for one
use. LF endings, `zig fmt` clean.
- Tests need to stay fast and have a runtime limit: the unit tests run in well under a second; the one end-to-end test
(a tiny VC6 project through a hand-written build.ninja, opt-in by DCP_VC6 and DCP_NINJA) in about a second. E2e tests
are kept to the absolute bare minimum and optimized for speed.
