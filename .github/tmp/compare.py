"""Runs of one image by the code of main (every file copied out) and of this branch (copied, and read from the image), table by table.

python compare.py <this checkout> <checkout of main> <work folder> <image> [name]   All runs write to the same folder, one after another."""
from __future__ import annotations
import collections, contextlib, hashlib, json, os, re, shutil, sqlite3, subprocess, sys, threading, time, zlib
from pathlib import Path

LONG = "\\\\?\\" if os.name == "nt" else ""
def long(p): return LONG + str(Path(p).resolve()) if LONG else str(p)
def rmtree(p): shutil.rmtree(long(p), ignore_errors=True)

def used(folder):
    """Bytes the folder takes on the drive, sparse files by what is stored of them."""
    total=0
    if os.name=="nt":
        import ctypes
        k=ctypes.WinDLL("kernel32"); k.GetCompressedFileSizeW.restype=ctypes.c_uint32
    for top,_d,names in os.walk(long(folder)):
        for n in names:
            p=os.path.join(top,n)
            try:
                if os.name=="nt":
                    high=ctypes.c_uint32(); low=k.GetCompressedFileSizeW(ctypes.c_wchar_p(p),ctypes.byref(high)); total+=0 if low==0xFFFFFFFF else (high.value<<32)+low
                else: total+=os.lstat(p).st_blocks*512
            except OSError: pass
    return total

def given_back(out):
    """What the folder takes once the process that read the image has ended."""
    end=time.time()+120
    while out.exists() and any(out.glob("*/rapidtriage-lazy-tree.filled")) and time.time()<end: time.sleep(.2)
    time.sleep(1); return used(out) if out.exists() else 0
def moved(a, b):
    rmtree(b)
    for _ in range(60):
        try: os.rename(a,b); return
        except PermissionError: time.sleep(1)
    os.rename(a,b)
def watched(command, **options):
    """The finished run; after 12 minutes the stacks of every Python process are printed and the run is ended."""
    import tempfile
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        p=subprocess.Popen(command,stdout=out,stderr=err,**options)
        try: p.wait(720)
        except subprocess.TimeoutExpired:
            print("STUCK",command[-3:],flush=True)
            import psutil
            for q in psutil.process_iter(["pid","cmdline"]):
                line=" ".join(q.info["cmdline"] or [])
                if "python" in line.lower() and q.pid!=os.getpid():
                    print("PROCESS",q.pid,line[:300],flush=True)
                    if "ways.py" not in line: print(subprocess.run(["py-spy","dump","--pid",str(q.pid)],capture_output=True,text=True,encoding="utf-8",errors="replace").stdout[-6000:],flush=True)
            subprocess.run(["taskkill","/F","/T","/PID",str(p.pid)]) if os.name=="nt" else p.kill(); p.wait()
        texts=[]
        for f in (out,err): f.seek(0); texts.append(f.read().decode("utf-8","replace"))
        return subprocess.CompletedProcess(command,p.returncode,*texts)
def run(checkout, image, out, *, env=None, args=(), mode="fraud", watch=True):
    free=[shutil.disk_usage(out.parent).free]; low=[free[0]]; done=threading.Event()
    def look():
        while not done.wait(.1): low[0]=min(low[0],shutil.disk_usage(out.parent).free)
    t=threading.Thread(target=look); t.start(); began=time.time()
    try:
        p=watched([sys.executable,"-m","rapidtriage","run",str(image),"--mode",mode,"--output-dir",str(out),*args],cwd=out.parent,
            env={**{k:x for k,x in os.environ.items() if not k.startswith("RAPIDTRIAGE_")},"RAPIDTRIAGE_NATIVE_MIN_FREE_GB":"1","RAPIDTRIAGE_NO_BROWSER":"1","PYTHONPATH":str(checkout),"PYTHONIOENCODING":"utf-8",**({"RAPIDTRIAGE_E01_MATERIALIZE":"lazy"} if Path(checkout)==Path.cwd() else {}),**(env or {})},
            )
    finally: done.set(); t.join()
    return {"code":p.returncode,"seconds":round(time.time()-began,1),"peak":free[0]-low[0],"kept":given_back(out),"out":p.stdout[-3000:],"err":p.stderr[-3000:]}

def mode_of(out):
    try: found=re.findall(r'"e01_materialization": \{[^{}]*?"mode": "(\w+)"',(out/"rapidtriage-run-summary.json").read_text(encoding="utf-8"))
    except OSError: return "no results"
    return found[0] if found else "full"
def stage_of(out): return next((out/n for n in ("_e01","_disk_image") if (out/n).is_dir()),out/"_e01")

STAMP=re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|\+00:00)|\d{8}T\d{12}")
HEX=re.compile(r"\b[0-9a-f]{32}\b|\b[0-9a-f]{8}-[0-9a-f-]{27}\b")
def flat(value, path=""):
    if isinstance(value, dict):
        if not value: yield path,"{}"
        for k,v in value.items(): yield from flat(v,f"{path}.{k}")
    elif isinstance(value, list):
        if not value: yield path,"[]"
        for v in value: yield from flat(v,path+"[]")
    else: yield path,repr(value)

def tables(out):
    """name -> list of rows (each a tuple of (field, value))."""
    found={}
    skip=stage_of(out)
    for p in sorted(out.rglob("*")) if not LONG else sorted(Path(t)/n for t,d,ns in os.walk(out) if not t.startswith(str(skip)) for n in ns):
        if skip in p.parents or not p.is_file(): continue
        name=STAMP.sub("T",p.relative_to(out).as_posix())
        if p.suffix==".jsonl": found[name]=[tuple(flat(json.loads(l))) for l in p.read_text(encoding="utf-8").split("\n") if l]
        elif p.suffix==".json":
            data=json.loads(p.read_text(encoding="utf-8"))
            for key,value in (data.items() if isinstance(data,dict) else [("",data)]):
                rows=value if isinstance(value,list) else [value]
                found[f"{name}#{key}"]=[tuple(flat(r)) for r in rows]
        elif p.suffix==".md": found[name]=[((name,repr(l)),) for l in p.read_text(encoding="utf-8").splitlines()]
        elif p.suffix==".db":
            with contextlib.closing(sqlite3.connect(f"file:{p.as_posix()}?mode=ro",uri=True)) as con:
                for (t,) in con.execute("select name from sqlite_master where type='table' and sql not like '%VIRTUAL%' and name not like '%~_idx' escape '~' and name not like '%~_data' escape '~' and name not like '%~_fts~_content' escape '~' and name not like 'sqlite~_stat%' escape '~' order by 1").fetchall():
                    cur=con.execute(f'select * from "{t}"'); cols=[c[0] for c in cur.description]; rows=[]
                    for r in cur:
                        if "data_codec" in cols:
                            # WHY: format: a database that is filled a second time keeps the same rows without compressing them.
                            r=dict(zip(cols,r)); codec,blob=r.pop("data_codec"),r.pop("data_blob")
                            if codec=="zlib": r["data_json"]=zlib.decompress(blob).decode("utf-8")
                            r=tuple(r.values())
                        names_of=[c for c in cols if c not in ("data_codec","data_blob")] if "data_codec" in cols else cols
                        row=[]
                        for c,v in zip(names_of,r):
                            if isinstance(v,str) and v[:1] in "{[":
                                try: row+=list(flat(json.loads(v),"."+c)); continue
                                except ValueError: pass
                            row.append(("."+c,repr(v)))
                        rows.append(tuple(row))
                    found[f"{name}#{t}"]=rows
    stage=skip
    for p in (stage/"_system/existing_files.jsonl",stage/"_system/deleted_files.jsonl"):
        if p.is_file(): found["_e01/"+p.name]=[tuple(flat(json.loads(l))) for l in p.read_text(encoding="utf-8").split("\n") if l]
    for p in [stage/"ads-map.json"]:
        if p.is_file(): found["_e01/"+p.name]=[tuple(flat(json.loads(p.read_text(encoding="utf-8"))))]
    for folder in ("ads",):
        found["_e01/"+folder]=[(("name",p.name),("sha256",hashlib.sha256(p.read_bytes()).hexdigest())) for p in sorted((stage/folder).glob("*"))]
    if (stage/"_system/MFT.bin").is_file(): found["_e01/MFT.bin"]=[(("sha256",hashlib.sha256((stage/"_system/MFT.bin").read_bytes()).hexdigest()),)]
    return found

def varying(a, b):
    """The (table, field) pairs that two runs of the same code give different values: ids, run times, measured speeds."""
    out=set()
    for name in a.keys()&b.keys():
        x=collections.defaultdict(collections.Counter); y=collections.defaultdict(collections.Counter)
        for store,rows in ((x,a[name]),(y,b[name])):
            for r in rows:
                for f,v in r: store[f][v]+=1
        out|={(name,f) for f in x.keys()|y.keys() if x[f]!=y[f]}
    return out

ABOUT_THE_PROGRAM=re.compile(r"(package_source_sha256|package_source_file_count|engine_sha256|executed_sha256|abi_version|native_engines\[\]\.(path|sha256|source_digest)|row_builds\[\]\.sha256|media_scan_builds|manifest_sha256|known_categories\[\]|elapsed_s|walk_seconds|copy_seconds|duration_ms|utilization_percent|read_image_on_demand)$")
HOW_IT_WAS_READ=re.compile(r"\.extract_engine\.(media_reader|python_reads|rerun_reason)$|MD5/SHA1|tracked_outputs\[\]\.size_bytes$|\.(e01_materialization|e01_catalog|e01_selective)\b|\.native_extraction_stats\.skipped_")
def difference(a, b, noise):
    report=[]; same=rows=0
    for name in sorted(a.keys()|b.keys()):
        if name not in a or name not in b: report.append((name,"only in the "+("first" if name in a else "second"),[])); continue
        clean=lambda rs:[tuple(x for x in r if (name,x[0]) not in noise and not ABOUT_THE_PROGRAM.search(name+x[0]) and not HOW_IT_WAS_READ.search(x[0])) for r in rs] if not name.endswith(("#decoder_history","#media_scan_builds")) and "run-checkpoints" not in name and "#hash_cache_" not in name and name!="rapidtriage-files.json#core_accuracy_gates" else []
        x,y=clean(a[name]),clean(b[name]); rows+=len(x)
        if x==y: same+=1; continue
        if name.startswith('rapidtriage-run-summary') and [sorted(r) for r in x]==[sorted(r) for r in y]: same+=1; continue
        cx,cy=collections.Counter(map(lambda r:tuple(sorted(r)),x)),collections.Counter(map(lambda r:tuple(sorted(r)),y))
        if cx==cy: report.append((name,"same rows in another order",[])); continue
        gone,new=list((cx-cy).elements()),list((cy-cx).elements()); fields=collections.Counter()
        show=[]
        for r,s in zip(gone,new):
            d=sorted(set(r)^set(s)); fields.update({f for f,_ in d})
            if len(show)<3: show.append([x for x in d][:8])
        if len(gone)!=len(new): show.append([("rows",f"{len(x)} -> {len(y)}"),*( (gone[len(new):] or new[len(gone):])[0][:12])])
        report.append((name,f"{len(gone)} of {len(x)} rows differ; fields {dict(fields.most_common(12))}",show))
    return report,same,rows

def trees(full, lazy_plan):
    """The copied tree against the plan of the on-demand one: names, sizes, times and content."""
    con=sqlite3.connect(f"file:{lazy_plan.as_posix()}?mode=ro",uri=True); wrong=[]; seen=set(); head=0
    base=long(full)
    planned={r[0]:r[1:] for r in con.execute("select relpath,size,mtime_ns,digest,digest_length,is_dir from entries")}
    for top,dirs,names in os.walk(base):
        for n in names:
            p=os.path.join(top,n); rel=os.path.relpath(p,base).replace(os.sep,"/"); s=os.stat(p); seen.add(rel)
            if rel not in planned:
                if not rel.startswith("$Extend/$UsnJrnl"): wrong.append(("missing",rel))
                continue
            size,mtime,digest,length,_=planned[rel]
            with open(p,"rb") as f: d=hashlib.sha256(f.read(length)).digest()
            head+=length<size
            if size!=s.st_size or digest!=d or (mtime is not None and abs(mtime-s.st_mtime_ns)>=100): wrong.append((rel,size,s.st_size,mtime,s.st_mtime_ns,d==digest))
    wrong+=[("only planned",r) for r,v in planned.items() if not v[4] and r not in seen]
    con.close(); return {"files":len(seen),"known by their head only":head,"wrong":len(wrong),"first":wrong[:5]}

def show(title, result):
    report,same,rows=result
    found=re.compile(r"^(artifacts/.*[.]jsonl|_e01/.*|rapidtriage-case[.]db#.*|rapidtriage-timeline[.]json#events|rapidtriage-indicators[.]json#(?!stage).*|rapidtriage-(files|docs)[.]json#(?!hash_cache|core_acc|stage).*|docs-extract.*|files-extract.*|carving/.*|analyses/.*[.]jsonl)$")
    print(f"COMPARE {title}: {same} tables equal, {len(report)} not, {rows} rows; of what was found not equal: {[n for n,_t,_s in report if found.match(n)]}",flush=True)
    for name,text,shown in report:
        print("  TABLE",name,"|",text)
        for s in shown: print("     ",json.dumps(s,ensure_ascii=False)[:900])

def three_ways(new, main, work, image, name, *, mode="fraud", args=(), repeat=1):
    work=Path(work).resolve(); out=work/"run"; kept={}; times=collections.defaultdict(list)
    ways=[("main",main,{},()),("main again",main,{},()),("copied",new,{"RAPIDTRIAGE_E01_MATERIALIZE":""},()),("on demand",new,{"RAPIDTRIAGE_E01_MATERIALIZE":""},("--read-image-on-demand",))]
    if os.name!="nt": ways.pop()
    for turn in range(repeat):
        for label,code,env,more in ways:
            if turn and label in ("main again","copied"): continue
            rmtree(out); r=run(code,image,out,env=env,args=(*args,*more),mode=mode); times[label.removesuffix(" again")].append((r["seconds"],r["peak"],r["kept"]))
            if r["code"] not in (0,) : print("RUN",name,label,r["code"],r["out"][-800:],r["err"][-1500:])
            print("RAN",name,label,mode_of(out),{k:r[k] for k in ("code","seconds","peak","kept")},flush=True)
            if not turn: target=work/("kept "+label); moved(out,target); kept[label]=target
    read={k:tables(v) for k,v in kept.items()}
    noise=varying(read["main"],read["main again"])
    if "-v" in sys.argv: print("NOISE",sorted(noise))
    show(f"{name}: main and the copying run of the branch",difference(read["main"],read["copied"],noise))
    if "on demand" in kept:
        show(f"{name}: copied and on demand, both of the branch",difference(read["copied"],read["on demand"],noise))
        show(f"{name}: main and on demand",difference(read["main"],read["on demand"],noise))
        plan=stage_of(kept["on demand"])/"rapidtriage-lazy-tree.sqlite"
        if plan.is_file(): print("TREE",name,json.dumps(trees(next(p for n in ("fs","filesystem") if (p:=stage_of(kept["main"])/n).is_dir()),plan),ensure_ascii=False,default=str))
    for k,v in times.items(): print("COST",name,k,"seconds",[x[0] for x in v],"most space taken MB",[x[1]>>20 for x in v],"kept MB",[x[2]>>20 for x in v])
    return kept

if __name__=="__main__":
    new,main,work,image=map(lambda p:Path(p).resolve(),sys.argv[1:5]); work.mkdir(parents=True,exist_ok=True)
    three_ways(new,main,work,image,image.name)
