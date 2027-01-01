"""Intact real NTFS volumes: nothing of them may be called damaged. python intact.py <reference checkout> <work folder>"""
import hashlib, json, os, random, shutil, subprocess, sys, tempfile, threading, time, traceback
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import volumes as v

CHECK = r'''
import hashlib, json, os, sys, io
from pathlib import Path
from unittest.mock import patch
from rapidtriage.core import e01_native
image, engine, out = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
os.environ.update(RAPIDTRIAGE_E01_EXTRACT_ENGINE=engine, RAPIDTRIAGE_NATIVE_MIN_FREE_GB="0", RAPIDTRIAGE_E01_MATERIALIZE="full")
r = e01_native.extract_e01_native(image, [image], out/"fs", system_dir=out/"system", raw=True)
tree = hashlib.sha256(); count = 0
base = "\\\\?\\"+str(out.resolve()/"fs") if os.name=="nt" else str(out/"fs")
for folder, dirs, names in os.walk(base):
    dirs.sort()
    for n in sorted(names):
        p=os.path.join(folder,n); s=os.stat(p); d=hashlib.sha256()
        if s.st_size < 1<<30:
            with open(p,"rb") as f: d=hashlib.file_digest(f,"sha256")
        tree.update(f"{os.path.relpath(p,base)}|{s.st_size}|{s.st_mtime_ns}|{d.hexdigest()}\n".encode("utf-8","surrogatepass")); count+=1
e=r["existing_files"]; st=r["stats"]
print("FACTS"+json.dumps({"engine": (r.get("extract_engine") or {}).get("active","python"), "files": st["files"], "errors": st["errors"], "records": st["mft_record_count"],
 "not_there": st.get("mft_records_not_there",0), "not_in_place": e.get("records_not_in_place",0) or int(bool(e.get("records_in_use_unread"))), "no_room": st.get("mft_without_room_bytes",0), "error": e.get("error"),
 "deleted": r["deleted_files"].get("counts",{}).get("listed"), "mft": hashlib.sha256((out/"system/MFT.bin").read_bytes()).hexdigest()[:16], "tree": tree.hexdigest()[:16], "count": count}))
'''
here=Path.cwd(); reference=Path(sys.argv[1]).resolve(); work=Path(sys.argv[2]).resolve(); work.mkdir(parents=True,exist_ok=True)
script=work/"check.py"; script.write_text(CHECK)
bad=[]; rows=0
def check(name, image, engines=("rust","python")):
    global rows
    seen={}
    for engine in engines:
        for place,label in ((here,"new"),(reference,"before")):
            out=work/"out"; shutil.rmtree("\\\\?\\"+str(out) if os.name=="nt" else out,ignore_errors=True)
            t=time.time()
            done=subprocess.run([sys.executable,str(script),str(image),engine,str(out)],env={**os.environ,"PYTHONPATH":str(place)},cwd=work,capture_output=True,text=True,encoding="utf-8",errors="replace")
            line=next((l[5:] for l in done.stdout.splitlines() if l.startswith("FACTS")),None)
            if line is None: bad.append(name); print("FAILED",name,engine,label,done.stderr[-1200:]); continue
            facts=json.loads(line); seen[engine,label]=facts
            print("ROW",name,label,round(time.time()-t,1),line,flush=True)
            if label=="new":
                rows+=1
                if facts["not_there"] or facts["not_in_place"] or facts["no_room"] or facts["error"]: bad.append(name); print("FALSE ALARM",name,engine)
    for engine in engines:
        a,b=seen.get((engine,"new")),seen.get((engine,"before"))
        if a and b and {k:x for k,x in a.items() if not k.startswith("not_in")}!={k:x for k,x in b.items() if not k.startswith("not_in")}: bad.append(name); print("DIFFERS FROM BEFORE",name,engine)
    shutil.rmtree("\\\\?\\"+str(work/"out") if os.name=="nt" else work/"out",ignore_errors=True)

def guarded(name, body):
    try: body()
    except Exception: bad.append(name+" (not made)"); traceback.print_exc()

def windows():
    def case(name, mb, files=600, top=60_000, more=None, live=False, disk=True, engines=("rust","python"), **options):
        def body():
            vol=v.WinVolume(work,name.replace(" ","_"),mb,**options)
            try:
                if files: v.fill(vol.root,files,top=top,seed=mb+files)
                if more: more(vol)
                if live:
                    stop=threading.Event()
                    def writing():
                        rng=random.Random(5); n=0
                        while not stop.is_set():
                            p=vol.root/f"live{n}.txt"; n+=1
                            try:
                                p.write_bytes(rng.randbytes(rng.choice((100,5000,20000))))
                                if n%3==0: (vol.root/f"live{n-2}.txt").unlink()
                            except OSError: time.sleep(.01)
                    w=threading.Thread(target=writing); w.start(); time.sleep(3)
                    for k in range(3): vol.image(work/f"live{k}.raw",live=True)
                    stop.set(); w.join()
                else: vol.image(work/"volume.raw")
            finally: vol.close()
            if live:
                for k in range(3): check(f"{name} {k}",work/f"live{k}.raw",engines); (work/f"live{k}.raw").unlink()
            else: check(name+" volume",work/"volume.raw",engines)
            if disk and options.get("sector",512)==512 and not live: check(name+" disk",vol.whole_disk(work/"disk.raw"),engines); (work/"disk.raw").unlink()
            (work/"volume.raw").unlink(missing_ok=True)
            vol.file.unlink(missing_ok=True)
        guarded(name,body)
    case("empty 10 MB",10,files=0)
    case("small 16 MB",16,files=200,top=3000)
    for unit,mb in (("512",64),("1024",64),("2048",64),("4096",64),("8192",64),("16K",96),("32K",128),("64K",200),("128K",300),("512K",400),("2M",700)):
        case(f"cluster {unit}",mb,files=500 if mb<300 else 150,unit=unit,disk=unit in ("4096","64K"))
    case("large records",96,extra="/L"); case("large records",200,extra="/L"); case("large records 1 MB files",300,extra="/L",files=200,top=1_000_000)
    case("compressed volume",96,extra="/C",unit="4096")
    case("sparse and compressed files",200,more=lambda vol:v.sparse_and_compressed(vol.root,big=900<<20),engines=("rust",))
    case("4K sectors",128,sector=4096)
    case("4K sectors large records",128,sector=4096,extra="/L")
    def crowd(vol):
        a=vol.root/"many"; a.mkdir()
        for d in range(60):
            f=a/str(d); f.mkdir()
            for n in range(2000): (f/f"{n}.txt").write_bytes(b"x"*(n%900))
        for d in range(0,60,3):
            for n in range(0,2000,2): (a/str(d)/f"{n}.txt").unlink()
    case("120,000 files",700,more=crowd,engines=("rust",))
    def broken_up(vol):
        """Fill the volume, free every other file, and let the $MFT grow into the holes."""
        n=0
        try:
            while True: (vol.root/f"f{n}.bin").write_bytes(b"z"*12_288); n+=1
        except OSError: pass
        for k in range(0,n,2): (vol.root/f"f{k}.bin").unlink(missing_ok=True)
        try:
            for k in range(40_000): (vol.root/f"t{k}.txt").write_bytes(b"small")
        except OSError: pass
    case("$MFT in many pieces",80,files=50,more=broken_up)
    def shrunk(vol): v.diskpart(f"select volume {vol.letter}\nshrink desired=30")
    case("shrunk",200,more=shrunk)
    def checked(vol): v.run("chkdsk",f"{vol.letter}:","/f","/x",check=False)
    case("after chkdsk",96,more=checked)
    case("switched on",200,files=800,live=True)
    # The real system drive of the machine and a snapshot of it: only the file list is read, and only counts are shown.
    guarded("system drive",system_drive)

def system_drive():
    code=r'''
import sys, json, tempfile, io
from pathlib import Path
from rapidtriage.core.e01_native.ntfs_streams import NtfsMetadataStreams
from rapidtriage.core.e01_native.ntfs_deleted import DeletedFiles
class Device(io.RawIOBase):
    def __init__(s,p): s.f=open(p,"rb",buffering=0); s.at=0; s.size=int(sys.argv[2])
    def seek(s,o,w=0): s.at=o if w==0 else s.size+o if w==2 else s.at+o; return s.at
    def read(s,n=-1):
        a=s.at&~4095; e=-(-(s.at+n)//4096)*4096; s.f.seek(a); d=s.f.read(e-a)[s.at-a:][:n]; s.at+=len(d); return d
d=Device(sys.argv[1]); vol=NtfsMetadataStreams(d); t=Path(tempfile.mkdtemp())/"MFT.bin"; ok=vol.dump_mft(t); seen=[0]
with t.open("rb") as mft:
    f=DeletedFiles(vol,mft,t.parent,lambda n,r: seen.__setitem__(0,seen[0]+1)); n=sum(1 for _ in f._records()); lost,checked=f.records_not_in_place(); lost=lost or int(not checked)
t.unlink(); print("FACTS"+json.dumps({"records":vol.mft_record_count,"with a record":n,"not_there":vol.mft_records_not_there,"not_in_place":lost,"whole":ok,"runs":len(vol._runs)}))
'''
    global rows
    size=shutil.disk_usage("C:\\").total
    shadow=v.run("powershell","-NoProfile","-Command","$r=(Get-WmiObject -List Win32_ShadowCopy).Create('C:\\','ClientAccessible');(Get-WmiObject Win32_ShadowCopy|?{$_.ID -eq $r.ShadowID}).DeviceObject").strip()
    for name,place in (("system drive, a snapshot",shadow),("system drive, switched on","\\\\.\\C:")):
        done=subprocess.run([sys.executable,"-c",code,place,str(size)],env={**os.environ,"PYTHONPATH":str(here)},capture_output=True,text=True,encoding="utf-8",errors="replace")
        line=next((l[5:] for l in done.stdout.splitlines() if l.startswith("FACTS")),None)
        print("ROW",name,line or done.stderr[-1500:]); rows+=1
        if line is None or json.loads(line)["not_there"] or json.loads(line)["not_in_place"]: bad.append(name); print("FALSE ALARM",name)

def linux():
    mount=work/"mnt"; mount.mkdir()
    for driver in ("ntfs-3g","ntfs3"):
        for sector,cluster,mb in ((512,512,64),(512,1024,64),(512,4096,8),(512,4096,64),(512,65536,128),(512,1<<20,400),(1024,1024,64),(1024,4096,64),(2048,2048,64),(2048,8192,64),(4096,4096,64),(4096,65536,128)):
            name=f"mkntfs {driver} sector {sector} cluster {cluster} {mb} MB"
            def body():
                image=work/"volume.raw"
                with image.open("wb") as f: f.truncate(mb<<20)
                v.run("mkntfs","-F","-Q","-s",str(sector),"-c",str(cluster),"-p","0","-H","0","-S","0",str(image))
                v.run("sudo","mount","-t",driver,"-o",f"loop,uid={os.getuid()}"+(f",sector_size={sector}" if False else ""),str(image),str(mount))
                try: v.fill(mount,80 if mb<20 else 500,top=3000 if mb<20 else 60_000,seed=sector+cluster,windows=False); driver=="ntfs3" or v.sparse_and_compressed(mount,big=300<<20)
                finally: v.run("sync"); v.run("sudo","umount",str(mount))
                check(name,image,("rust","python")); image.unlink()
            guarded(name,body)
(windows if os.name=="nt" else linux)()
print("SUMMARY",json.dumps({"extractions of the new code":rows,"problems":bad},ensure_ascii=False))
