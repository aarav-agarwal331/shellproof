"""Runs random commands in real bash, where every program is a recorder, and checks that
shellproof listed everything that ran. Also reports what bashlex and tree-sitter-bash saw.
Started by commands.sh."""
import os,sys,random,subprocess,json,signal,time,resource,ctypes
wid=int(sys.argv[1]);seed=int(sys.argv[2]);budget=float(sys.argv[3]);base=f"/tmp/shellproof-commands/{wid}";LOG=f"{base}/log";BIN=f"{base}/bin"
rnd=random.Random(seed*1000+wid)
import warnings;warnings.filterwarnings("ignore")
import bashlex,bashlex.ast,tree_sitter,tree_sitter_bash
TS=tree_sitter.Parser(tree_sitter.Language(tree_sitter_bash.language()))
uid=20000+wid;os.chown(base,uid,uid);os.chown(LOG,uid,uid);os.chown(base+"/cwd",uid,uid)
os.setgid(uid);os.setgroups([]);os.setuid(uid);os.chdir(base+"/cwd")
S=["aa","bb","cc","dd"]
def w(d):
    r=rnd.random()
    if r<.45:return rnd.choice(S+["x","-n","1","a b".replace(" ","\\ ")])
    if r<.55:return "'"+rnd.choice(["aa","bb cc","$x","a;bb","`bb`","\\"])+"'"
    if r<.67:return '"'+rnd.choice(["aa","$x","$(%s)"%c(d-1),"a\\\"b","`%s`"%rnd.choice(S),"${x:-aa}","#"])+'"'
    if r<.77:return rnd.choice(["$x","${x}","$y","$IFS","$1","$@","${x:-bb}","${#x}","${x#a}","$((n+1))","${x/a/b}"])
    if r<.83:return "$(%s)"%c(d-1)
    if r<.87:return rnd.choice(["{aa,bb}","*","a{b,c}","~","[ab]","{","}","a=b","#x","a#b"])
    if r<.92:return w(d)+w(d)
    if r<.95:return "$'"+rnd.choice(["a\\x61","a\\n","\\'bb"])+"'"
    return rnd.choice(["<(%s)"%c(d-1),"if","do","!","in","[[","time","esac"])
def simple(d):
    p="".join(rnd.choice(["x=","y=","n=1","x+=","A="])+(rnd.choice(["aa ","bb ","'aa x' ","$x ","\"$(cc)\" ","1 "])) if rnd.random()<.5 else "" for _ in range(rnd.choice([0,0,1])))
    head=rnd.choice(S*3+["eval","bash -c","env","timeout 1","command","exec","export","read","unset","set","[","test","echo","printf","xargs","nohup","$x","local","declare","'aa'","a\\a","trap","\"bb\""])
    a=" ".join(w(d) for _ in range(rnd.randint(0,3)))
    if head=="[":a+=" ]"
    red=rnd.choice([""]*8+[">f","2>&1","<f",">>f","<<<aa","&>f","<<E\n%s\nE"%rnd.choice(["aa","$(bb)","`cc`","$x"]),"<<'E'\n$(bb)\nE","2>$x"])
    if rnd.random()<.12:return p.strip() or "aa"
    return f"{p}{head} {a} {red}".strip()
def c(d):
    if d<=0:return rnd.choice(S)
    r=rnd.random()
    if r<.5:return simple(d)
    j=lambda:rnd.choice(["; ","\n"," && "," || "," | "," & ","|&",";"])
    if r<.75:return c(d-1)+j()+c(d-1)
    k=rnd.randint(0,8)
    b=lambda:c(d-1)+rnd.choice([";","\n"])
    return [lambda:f"( {c(d-1)} )",lambda:f"{{ {b()} }}",lambda:f"if {b()} then {b()} fi",lambda:f"for x in {w(d)} {w(d)}; do {b()} done",
      lambda:f"case {w(d)} in {w(d)}) {c(d-1)};; *) {c(d-1)};; esac",lambda:f"aa() {{ {b()} }}; {c(d-1)}",lambda:f"while cc; do {b()} break; done",
      lambda:f"[[ {w(d)} == {w(d)} ]] && {c(d-1)}",lambda:f"(( {rnd.choice(['n','x','1'])} + 1 )); {c(d-1)}"][k]()
T=["aa","bb","cc"," "," "," ",";","&","|","(",")","{","}","<",">","\n","'",'"',"\\","$","`","$(","${","x","=","x=","#","!","[[","]]","[","]","$((","))","<<E\n","\nE\n","if ","then ","fi","do ","done","for x in ","while ","case ","in ","esac",";;","eval ","{a,b}","*","~","&&","||","$x","%",":-","@","\t","-c","bash -c "]
def soup():
    if rnd.random()<.5:
        s=c(2);
        for _ in range(rnd.randint(1,3)):
            i=rnd.randrange(len(s)+1);s=s[:i]+rnd.choice(["",rnd.choice(T)])+s[i+rnd.randint(0,2):]
        return s
    return "".join(rnd.choice(T) for _ in range(rnd.randint(2,14)))
def vs(d):
    r=rnd.randint(0,13+(4 if d>0 else 0));v=rnd.choice("xy");S1=rnd.choice(S)
    q=lambda:vs(d-1)+"; "+vs(d-1)
    if r<4:return f"{v}={S1}"
    if r<8:return rnd.choice([f"${v}",f"${v} aa",f"\"${v}\" bb",f"aa ${{{v}}}"])
    return [lambda:f"{v}=${rnd.choice('xy')}",lambda:f"{rnd.choice(['export','readonly','declare','local'])} {v}={S1}",lambda:f"aa ${{{v}:={S1}}}",lambda:f"eval '{v}={S1}'",lambda:f"unset {v}",lambda:f"read {v} <<< {S1}",
      lambda:rnd.choice([f"( {q()} )",f"aa $({q()})",f"{{ {q()}; }}"]),lambda:f"{rnd.choice(['ff','aa'])}() {{ {q()}; }}; {vs(d-1)}; {rnd.choice(['ff','aa'])}",lambda:f"for {rnd.choice('xyz')} in aa bb; do {q()}; done",lambda:f"if {vs(d-1)}; then {q()}; else {vs(d-1)}; fi"][r-8]()
def vars_():
    if rnd.random()<.4:return rnd.choice(['','readonly x=cc; '])+f"ff() {{ {rnd.choice('xy')}={rnd.choice(S)}; {vs(0)}; }}; "+"; ".join(rnd.choice([f"x={rnd.choice(S)}","ff","$x","$y",f"y={rnd.choice(S)}",vs(0)]) for _ in range(rnd.randint(3,7)))
    s=vs(2)
    for _ in range(rnd.randint(1,5)):s+=rnd.choice(["; ","; ","; ","\n"," && "," || "," | "," & "])+vs(1)
    return s
def ours(cases):
    o=subprocess.run([base+"/sp","--batch"],input=b"\0".join(x.encode() for x in cases)+b"\0",capture_output=True).stdout.decode().split("\n")
    return [json.loads(l) for l in o if l]
def match(pat,argv):
    if not pat:return not argv
    p=pat[0]
    if isinstance(p,dict) and "many" in p:return any(match(pat[1:],argv[i:]) for i in range(len(argv)+1))
    if not argv:return False
    if isinstance(p,str) and p!=argv[0]:return False
    return match(pat[1:],argv[1:])
resource.setrlimit(resource.RLIMIT_AS,(3<<30,3<<30))
def lim():
    resource.setrlimit(resource.RLIMIT_FSIZE,(1<<20,1<<20));resource.setrlimit(resource.RLIMIT_NPROC,(80,80));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
def truth(s):
    open(LOG,"w").close()
    for f in os.listdir("."):
        try:os.unlink(f)
        except OSError:pass
    open("f","w").write("aa\n")
    p=subprocess.Popen([BIN+"/bash","-c",s],env={"PATH":BIN},stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,preexec_fn=lim)
    try:p.wait(.3)
    except subprocess.TimeoutExpired:pass
    try:os.kill(-1,signal.SIGKILL)
    except ProcessLookupError:pass
    p.wait()
    d=open(LOG,"rb").read(300000).decode("utf8","replace").split("\x01\0")
    return [x.split("\0")[:-1] for x in d if x]
def ts(s):
    t=TS.parse(s.encode())
    if t.root_node.has_error:return None
    out=[];dyn=False
    st=[t.root_node]
    while st:
        n=st.pop();st+=n.children
        if n.type=="command_name":
            k=n.children[0] if n.children else n
            x=n.text.decode()
            if any(z in x for z in "$`*?{[~") :dyn=True
            out.append(x)
    return out,dyn
class Hang(BaseException):pass
def _h(*a):raise Hang
signal.signal(signal.SIGALRM,_h)
def bl(s):
    signal.setitimer(signal.ITIMER_REAL,.5)
    try:t=bashlex.parse(s)
    except Hang:res["bl_hang"]+=1;ex["hang"].append((s,"",""));return None
    except Exception:return None
    finally:signal.setitimer(signal.ITIMER_REAL,0)
    out=[];dyn=[False]
    class V(bashlex.ast.nodevisitor):
        def visitcommand(self,n,parts):
            ws=[p for p in parts if p.kind=="word"]
            if ws:
                out.append(ws[0].word)
                if ws[0].parts or any(z in s[ws[0].pos[0]:ws[0].pos[1]] for z in "$`*?{[~"):dyn[0]=True
    for x in t:V().visit(x)
    return out,dyn[0]
import re
strip=lambda x:re.sub(r"['\"\\]","",x)
WR=("eval","bash","env","timeout","command","exec","xargs","nohup","trap")
res=dict(n=0,ran=0,ours_ok=0,ours_miss=0,ts_ok=0,ts_miss=0,bl_ok=0,bl_miss=0,bl_hang=0);ex={"ours":[],"ts":[],"bl":[],"hang":[]}
end=time.time()+budget
while time.time()<end:
    cs=[(vars_() if rnd.random()<.35 else soup() if rnd.random()<.4 else c(rnd.randint(1,3))).replace("\0","") for _ in range(100)]
    for s,o in zip(cs,ours(cs)):
        if time.time()>end:break
        ran=truth(s);res["n"]+=1
        if ran:res["ran"]+=1
        if o["reason"] is None:
            res["ours_ok"]+=1
            bad=[a for a in ran if not any(match(p,a) for p in o["commands"])]
            if bad:res["ours_miss"]+=1;ex["ours"].append((s,bad[0],o["commands"]))
        for k,f in(("ts",ts),("bl",bl)):
            r=f(s)
            if r is None:continue
            names=[strip(x) for x in r[0]]
            if r[1] or any(x in WR for x in names):continue # generous: counts as "asks a human"
            res[k+"_ok"]+=1
            bad=[a for a in ran if a[0] not in names]
            if bad:res[k+"_miss"]+=1;ex[k].append((s,bad[0],r[0]))
print(json.dumps([res,{k:sorted(v,key=lambda z:len(z[0]))[:12] for k,v in ex.items()}]))
