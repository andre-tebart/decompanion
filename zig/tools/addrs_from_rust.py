"""One-off migration: the address comments of a project's sources to addrs/<target>.txt.

    python -I addrs_from_rust.py <rust dcp.exe> <zig dcp.exe> <project root> <target>... [--from-store]

Reads what the Rust dcp knows (it must have refreshed its store; the first command below does that):
- the functions: `dcp --target T functions --json` (address, name, unit), every one of them;
- the data definitions: the Rust store build/<T>.sqlite, its `src:` claims of kind `source` with what=data.
And the library symbols of our link's /MAP (`dcp map T` of the Zig dcp gives its path) that our link places (a
section, not absolute; an archive member's or an import's): when our image equals the original (`dcp status T`
says image=equal), each at our address, which is the original's; else those the Rust store placed in the original
(the `name` claims of S.crt.code, S.crt.refs, S.crt.data, S.lib.data: decorated names; S.thunk and S.imports:
`DLL!name`), at the store's address. One name per address (the map's first there); a name the map has more than
once is written `unit:name` (the unit: its object's stem), skipped when that is ambiguous too. --from-store takes
the store's placements even for an equal image (to check one against the other).
Writes <root>/addrs/<T>.txt: `0x%08x name` per line, sorted by address. A name two units define (statics) is
written `unit:name` (the unit: the source file's stem). Not written: the views (`#define` names for parts of another
datum: no symbols of the link), the extern declarations (the definition's entry covers them), the `unlinked` and
`removed by /OPT:REF` functions and the definitions no symbol of our link has (`dcp list T --state missing`: a
common /OPT:REF dropped; the original does not hold them), the comments' descriptions.
"""
import collections, json, os, sqlite3, subprocess, sys


def undecorate(name):
    """coff.zig's: `_f`, `_f@12`, `@f@8` -> f; a C++ name stays."""
    if not name or name[0] == "?":
        return name
    s = name[1:] if name[0] in "_@" else name
    at = s.rfind("@")
    if at > 0 and at + 1 < len(s) and s[at + 1:].isdigit():
        return s[:at]
    return s


def read_map(path):
    """The publics and statics: (name, va, lib, object, section) in the map's order."""
    syms, part = [], None
    for line in open(path, encoding="latin-1"):
        w = line.split()
        if line.strip().startswith("Address") and "Publics by Value" in line:
            part = "symbols"
            continue
        if part != "symbols" or len(w) < 3 or len(w[0]) != 13 or w[0][4] != ":":
            continue
        try:
            sec, va = int(w[0][:4], 16), int(w[2], 16)
        except ValueError:
            continue
        obj = [x for x in w[3:] if x not in ("f", "i")]
        obj = obj[0] if obj else ""
        lib, _, o = obj.rpartition(":")
        syms.append((w[1], va, lib or None, o, sec))
    return syms


def library_entries(dcp, zdcp, root, t, items, from_store):
    env = dict(os.environ, DCP_NO_DAEMON="1")
    run = lambda *a: subprocess.run([zdcp, "--root", root, *a], env=env, capture_output=True, text=True, check=True).stdout
    path = run("map", t).split()[0].split("=", 1)[1]
    syms = read_map(path)
    equal = run("status", t).startswith("target=%s image=equal" % t) and not from_store
    # the name each symbol is written as: its undecorated name when it is the first of that name (ours before a
    # library's, as map.Names), else unit:name when that names it alone
    ours = lambda s: s[2] is None and s[3].endswith(".obj")
    first, count = {}, collections.Counter()
    for k, s in enumerate(syms):
        u = undecorate(s[0])
        count[(u, s[3].split(".")[0])] += 1
        if u not in first or (ours(s) and not ours(syms[first[u]])):
            first[u] = k

    def written(k):
        n, _, _, o, _ = syms[k]
        u = undecorate(n)
        if first[u] == k:
            return u
        unit = o.split(".")[0]
        return unit + ":" + u if count[(u, unit)] == 1 else None

    taken = {a for a, _, _ in items}
    # the library symbols and the commons (the tentative definitions of library members, which the sources' lack)
    lib_syms = [k for k, s in enumerate(syms) if (s[2] is not None or s[3] == "<common>") and s[4] > 0]
    out, skipped = {}, 0
    if equal:
        placed = ((syms[k][1], k) for k in lib_syms)
    else:
        by_name, by_import = {}, {}
        for k in lib_syms:
            n, _, _, o, _ = syms[k]
            by_name.setdefault(n, []).append(k)
            if o.lower().endswith(".dll"):
                iat = n.startswith("__imp_")
                rest = n[6:] if iat else n
                for f in {rest, rest[1:], undecorate(rest)}:
                    by_import.setdefault((o.lower(), f, iat), k)
        db = sqlite3.connect("file:" + os.path.join(root, "build", t + ".sqlite") + "?mode=ro", uri=True)
        placed = []
        for by, lo, v in db.execute("select by, lo, value from claim where kind = 'name' and (by like 'rule:S.crt.%' "
                                    "or by like 'rule:S.lib.data%' or by like 'rule:S.thunk%' or by like 'rule:S.imports%')"):
            v = json.loads(v)
            n = v["name"]
            if "!" in n:
                thunk = n.startswith("thunk:")
                dll, _, f = n[6 if thunk else 0:].partition("!")
                k = next((by_import[x] for x in [(dll.lower(), f, not thunk), (dll.lower(), undecorate(f), not thunk)] if x in by_import), None)
            else:
                # the symbol of that name, of the claim's member (`lib:LIBC.LIB/memcpy.obj`) when it names one
                ks = by_name.get(n, [])
                member = v.get("unit", "").rpartition("/")[2].lower()
                ks = [k for k in ks if syms[k][3].lower() == member] or (ks if len(ks) == 1 else [])
                k = ks[0] if len(ks) == 1 else None
            if k is not None:
                placed.append((lo, k))
    for a, k in sorted(placed):
        if a in taken or a in out:
            continue
        name = written(k)
        if name is None or name in out.values():
            skipped += 1
            continue
        out[a] = name
    return [(a, n, None) for a, n in out.items()], equal, skipped


args = [a for a in sys.argv[1:] if a != "--from-store"]
dcp, zdcp, root, targets = args[0], args[1], args[2], args[3:]
for t in targets:
    env = dict(os.environ, DCP_NO_DAEMON="1")
    out = subprocess.run([dcp, "--root", root, "--target", t, "functions", "--json"], env=env,
                         capture_output=True, text=True, check=True).stdout
    items = [(f["addr"], f["name"], f["unit"]) for f in map(json.loads, out.splitlines())]
    db = sqlite3.connect("file:" + os.path.join(root, "build", t + ".sqlite") + "?mode=ro", uri=True)
    for lo, v in db.execute("select lo, value from claim where by like 'src:%' and kind = 'source'"):
        v = json.loads(v)
        if v["what"] == "data":
            items.append((lo, v["symbol"], v["unit"]))
    count = collections.Counter(name for _, name, _ in items)
    lines = [(a, name if count[name] == 1 else unit + ":" + name) for a, name, unit in items]
    libs, equal, skipped = library_entries(dcp, zdcp, root, t, items, "--from-store" in sys.argv)
    names = {n for _, n in lines}
    lines += [(a, n) for a, n, _ in libs if n not in names]
    lines.sort()
    os.makedirs(os.path.join(root, "addrs"), exist_ok=True)
    path = os.path.join(root, "addrs", t + ".txt")

    def write():
        with open(path, "w", newline="\n") as f:
            f.write("# %s: the original's address of each function and datum, by our link's name\n" % t)
            f.writelines("0x%08x %s\n" % x for x in lines)

    # the definitions no symbol of our link has (a common /OPT:REF dropped): the original does not hold them; a
    # library common no object of the link defines (its member holds nothing else of the link): unplaceable
    write()
    lib_addrs = {a for a, _, _ in libs}
    missing = set()
    for l in subprocess.run([zdcp, "--root", root, "list", t], env=env, capture_output=True, text=True, check=True).stdout.splitlines():
        state, a = l.split()[:2]
        if state == "missing" or (state == "unplaced" and int(a, 16) in lib_addrs):
            missing.add(int(a, 16))
    lines = [x for x in lines if x[0] not in missing]
    write()
    print("%s: %d entries (%d qualified), %d library symbols (%s; %d ambiguous names skipped), %d not in our link (or unplaceable) dropped" % (
        t, len(lines), sum(1 for n in count.values() if n > 1), len(libs),
        "our addresses: the image is equal" if equal else "the store's placements", skipped, len(missing)))
