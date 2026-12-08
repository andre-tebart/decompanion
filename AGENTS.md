decompanion is the tool for byte-matching decompilation of 32-bit x86 Windows PE images built with Visual C++ 6.

Core Design Principles:
- Every address of the target to decompile gets mapped over time and
we can always ask the tool: "What is at the address in the target?". At
the start of a project all addresses are unknown and over time more and more will become known. Once the decompilation is finished and everything is byte matched, the tooling will have the correct mapping of every address.
- To map these addresses decompanion will provide as much tooling as possible. It will also do its best to identify contradictions in the mapping.
- It serves this one toolchain and image format: no plugin layers, traits or registries for alternatives that do not exist. Solve the concrete VC6 / PE / x86 case directly.
- The build is the client project's own (CMake + Ninja, or a build.ninja written by hand) and builds without dcp. dcp reads it (Ninja's compile and link commands: the units, flags, libraries, link order and options) and checks it against the target; it builds nothing itself except replays of single commands of that build (a trial compile, the link with /VERBOSE and /MAP), and it never writes the build's definition.
- Everything is built from source, with no interventions. No byte of the target enters the build. No object, archive or linked image is patched after the fact. No code is spliced in from another compile. The target is read to learn what to aim for, never as material for the output. The exception is opaque binary assets: icons, bitmaps, cursors, raw data resources. They are not committed. The client's build extracts them from the user's own copy of the target, after checking its sha256, into a git-ignored directory, and uses them unchanged as inputs. What can be written as source is still committed as source: the resource script, dialogs, menus, string tables. dcp checks this of the build it reads, and every difference in output has one of two causes:
  1. The toolchain is deterministic and depends only on its inputs: the sources, their declaration order and counts, paths, flags, link order. Understand how the compiler or linker arrives at its output, and change the sources and the build's inputs until it emits the original's bytes.
  2. The output depends on state outside the inputs: the clock, the host's runtime (its qsort, its heap), temporary file names, memory left over from earlier work, a shared PDB, parallel processes. Patch the toolchain so that it behaves deterministically. The patched toolchain is part of the build's toolchain, and every patch states which state it removes and why.
- It states facts and offers queries; it does not prescribe a process. No work queues, no "what to do next": clients (people, scripts, agents) choose what to tackle from `dcp functions`, `dcp progress` and the journal.

Core Tech Principles:
- pure Rust: one binary `dcp` (the command line, the client and the project's daemon); the core does the computing, the CLI parses, refreshes and prints
- speed is one main priority. every command should be as optimized as possible without relying on complex caching workarounds. advanced caching with special invalidation logic is only ever accepted if we have exhausted all other simpler optimization options. guideline: read commands should be under 10ms in a "warm" state. builds should be under 1s in a "warm" state
- tests need to stay fast and have a runtime limit. e2e tests are kept to the absolute bare minimum and if needed they are also optimized for speed
