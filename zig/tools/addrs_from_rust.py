"""One-off migration: the address comments of a project's sources to addrs/<target>.txt.

    python -I addrs_from_rust.py <rust dcp.exe> <project root> <target>...

Reads what the Rust dcp knows (it must have refreshed its store; the first command below does that):
- the functions: `dcp --target T functions --json` (address, name, unit), every one of them;
- the data definitions: the Rust store build/<T>.sqlite, its `src:` claims of kind `source` with what=data.
Writes <root>/addrs/<T>.txt: `0x%08x name` per line, sorted by address. A name two units define (statics) is
written `unit:name` (the unit: the source file's stem). Not written: the views (`#define` names for parts of another
datum: no symbols of the link), the extern declarations (the definition's entry covers them), the `unlinked` and
`removed by /OPT:REF` functions (the original does not hold them), the comments' descriptions.
"""
import collections, json, os, sqlite3, subprocess, sys

dcp, root, targets = sys.argv[1], sys.argv[2], sys.argv[3:]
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
    lines = sorted((a, name if count[name] == 1 else unit + ":" + name) for a, name, unit in items)
    os.makedirs(os.path.join(root, "addrs"), exist_ok=True)
    with open(os.path.join(root, "addrs", t + ".txt"), "w", newline="\n") as f:
        f.write("# %s: the original's address of each function and datum, by our link's name\n" % t)
        f.writelines("0x%08x %s\n" % x for x in lines)
    print("%s: %d entries (%d qualified)" % (t, len(lines), sum(1 for n in count.values() if n > 1)))
