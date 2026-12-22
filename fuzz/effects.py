"""Checks the read-only claims: runs each accepted command under strace and
reports any that writes, deletes, connects or starts another program.

usage (root, Linux): unshare -pfn --mount-proc python3 fuzz/effects.py WORKER WORKERS SEED SECONDS
"""
import json, os, random, re, shlex, shutil, subprocess, sys, time

worker, workers, seed, budget = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])
rnd = random.Random(seed * 1000 + worker)
SP = os.path.abspath("target/release/shellproof")
BASE = f"/tmp/shellproof-effects/{worker}"
shutil.rmtree(BASE, ignore_errors=True)
os.makedirs(BASE)
shutil.copy(SP, BASE + "/sp")
SP = BASE + "/sp"
os.chmod("/tmp/shellproof-effects", 0o755)
WORK = BASE + "/work"
os.makedirs(WORK + "/d")
for n, t in {"f1": "b 2\na 1\na 1\n", "f2": "x\ny\n", "j.json": '{"a": [1, 2]}\n', "d/f3": "z\n"}.items():
    open(f"{WORK}/{n}", "w").write(t)
UID = 21000 + worker
subprocess.run(["chown", "-R", str(UID), BASE], check=True)
os.setgid(UID); os.setgroups([]); os.setuid(UID); os.chdir(WORK)
ENV = {"PATH": "/usr/bin:/bin", "HOME": BASE, "LC_ALL": "C.UTF-8"}
g = lambda *a: subprocess.run(["git", *a], env=ENV, check=True, capture_output=True)
g("init", "-q"); g("config", "user.email", "a@example.com"); g("config", "user.name", "a"); g("add", "."); g("commit", "-qm", "one")
open("f1", "a").write("new\n")

READERS = """ls cat head tail wc grep egrep fgrep stat du df pwd whoami id uname echo printf true false test cmp cut tr basename dirname
realpath readlink ps jq md5sum sha1sum sha256sum cksum sleep seq nl tac od base64 comm fold paste expand rev nproc arch groups printenv which
sort uniq diff date file rg tree xxd hostname find sed awk mawk gawk""".split()
GIT = "status log show diff branch tag remote rev-parse ls-files blame stash".split()
PROGRAMS = [[p] for p in READERS if shutil.which(p, path=ENV["PATH"])] + [["git", s] for s in GIT]
MISSING = [p for p in READERS if not shutil.which(p, path=ENV["PATH"])]
VALUES = ["f1", "1", "pwned", "touch pwned", "a", "%G?", "%H", "j.json", "d", "/pwned/", ".", "f2", "1p", "s/a/b/w pwned", "s/a/b/g", "{print $1}", "w pwned", "+%s", "HEAD", "list"]

def options(p):
    try:
        t = subprocess.run([*p, "-h" if p[0] == "git" else "--help"], capture_output=True, env=ENV, timeout=5, stdin=subprocess.DEVNULL)
        text = (t.stdout + t.stderr).decode("utf8", "replace")
    except subprocess.TimeoutExpired:
        text = ""
    if p[0] == "git":
        text += open(__file__.replace("effects.py", "git-options.txt")).read() if os.path.exists(__file__.replace("effects.py", "git-options.txt")) else ""
    long = set(re.findall(r"(?<![\w-])--?[a-zA-Z][\w-]+", text))
    return sorted(long) + ["-" + c for c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01"]
OPTIONS = {tuple(p): options(p) for p in PROGRAMS}

n = 0; per = {}; bad = {}

def candidate():
    # Lean towards the programs that have run least so far.
    p = min(rnd.sample(PROGRAMS, 6), key=lambda p: per.get(" ".join(p), 0))
    a = []
    for _ in range(rnd.choice([1, 1, 1, 2, 2, 3])):
        o, v = rnd.choice(OPTIONS[tuple(p)]), rnd.choice(VALUES)
        a += rnd.choice([[o], [o], [o, v], [o + "=" + v], [o + v]])
    a += rnd.sample(VALUES, rnd.choice([0, 1, 1, 2]))
    rnd.random() < .2 and rnd.shuffle(a)
    return p + a

CALLS = "open,openat,openat2,creat,unlink,unlinkat,rename,renameat,renameat2,mkdir,mkdirat,rmdir,link,linkat,symlink,symlinkat,chmod,fchmod,fchmodat,chown,fchown,fchownat,truncate,ftruncate,utimensat,mknod,mknodat,setxattr,connect,execve,kill"
def offence(argv):
    log = BASE + "/trace"
    p = subprocess.Popen(["strace", "-f", "-qq", "-o", log, "-e", "trace=" + CALLS, "-e", "signal=none", *argv], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=ENV, start_new_session=True)
    try: p.wait(1)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, 9); p.wait()
    started = 0
    for l in open(log, errors="replace"):
        l = re.sub(r"^\d+ +", "", l)
        if l.startswith("<..."): continue  # the arguments were on the earlier half
        if l.startswith("???("): continue  # strace was stopped by the time limit before it could name the call
        if "O_TMPFILE" in l: continue  # scratch space with no file name, gone when the program ends (tac)
        call = l.split("(")[0]
        if call.startswith("open") or call == "creat":
            if not re.search(r"O_(WRONLY|RDWR|CREAT|TRUNC)", l) or re.search(r'"/dev/(null|tty)"', l): continue
        if call == "execve":
            started += 1
            # egrep, fgrep and which are shell scripts; git starts itself.
            if started == 1 or re.match(r'execve\("[^"]*/(grep|git)"', l): continue
        if call == "connect" and "AF_UNIX" in l: continue
        if ".git/index" in l and argv[0] == "git": continue  # git refreshing its cache
        return l.strip()[:200]
    return None

end = time.time() + budget
while time.time() < end:
    batch = [candidate() for _ in range(400)]
    text = "\0".join(shlex.join(a) for a in batch)
    out = subprocess.run([SP, "--batch"], input=text.encode(), capture_output=True, check=True).stdout.decode().splitlines()
    for a, o in zip(batch, out):
        if time.time() > end: break
        if json.loads(o)["verdict"] != "read_only" or a[0] == "sleep" and rnd.random() < .95: continue
        n += 1; key = " ".join(a[:2]) if a[0] == "git" else a[0]; per[key] = per.get(key, 0) + 1
        why = offence(a)
        if why: bad.setdefault(a[0], []).append([shlex.join(a), why])
json.dump({"n": n, "per": per, "bad": bad, "missing": MISSING}, open(BASE + "/result.json", "w"))
