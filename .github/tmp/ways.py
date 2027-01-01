"""The images to compare. python ways.py <checkout of main> <work folder> <part>"""
import io, json, os, random, shutil, sqlite3, struct, subprocess, sys, threading, time, traceback, zipfile
from pathlib import Path
HERE=Path.cwd(); sys.path[:0]=[str(Path(__file__).parent),str(HERE)]
import compare as c
MAIN=Path(sys.argv[1]).resolve(); WORK=Path(sys.argv[2]).resolve(); WORK.mkdir(parents=True,exist_ok=True)
from tests.ewf_writer import write_e01

def part(body):
    try: body()
    except Exception: print("NOT DONE",body.__name__); traceback.print_exc()
    sys.stdout.flush()
def ways(image,name,**options): return c.three_ways(HERE,MAIN,WORK,image,name,**options)

def documents(root):
    """Documents, databases, pictures, mail and memory files that the collectors read whole."""
    import numpy  # noqa: F401
    from PIL import Image
    root=Path(root); docs=root/"Users"/"kim"/"Documents"; docs.mkdir(parents=True,exist_ok=True); rng=random.Random(9)
    for n in range(40):
        text=f"입금 계좌 송금 비밀 {n} invoice transfer password"
        with zipfile.ZipFile(docs/f"보고서 {n}.docx","w") as z:
            z.writestr("[Content_Types].xml",'<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
            z.writestr("word/document.xml",f'<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>')
            z.writestr("docProps/core.xml",'<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>tester</dc:creator></cp:coreProperties>')
        (docs/f"note{n}.txt").write_text((text+"\n")*rng.randrange(1,3000),encoding=("utf-8","cp949","utf-16")[n%3],errors="replace")
        (docs/f"mail{n}.eml").write_text(f"From: a{n}@example.com\r\nTo: b@example.com\r\nSubject: transfer {n}\r\nDate: Mon, 1 Jan 2024 10:00:00 +0900\r\n\r\n{text}\r\n",encoding="utf-8")
        (docs/f"paper{n}.pdf").write_bytes(b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/Contents 4 0 R>>endobj\n4 0 obj<</Length 44>>stream\nBT /F1 12 Tf (transfer money %d) Tj ET\nendstream endobj\n5 0 obj<</Author(tester)>>endobj\ntrailer<</Root 1 0 R/Info 5 0 R>>\n%%%%EOF\n"%n)
    pictures=root/"Users"/"kim"/"Pictures"; pictures.mkdir(exist_ok=True)
    for n in range(60):
        im=Image.frombytes("RGB",(160,120),rng.randbytes(160*120*3) if n%3 else bytes([n*4%256,40,90])*(160*120))
        kind=("jpg","png","bmp","gif","webp","tif")[n%6]; exif=Image.Exif(); exif[271]="Maker"; exif[306]="2024:01:02 03:04:05"
        im.save(pictures/(f"photo{n}.{kind}" if n%2 else f"사진 {n}.{kind}"),**({"exif":exif} if kind in("jpg","webp") else {}))
    shutil.copy(pictures/"photo1.png",pictures/"copy of photo.png"); shutil.copy(pictures/"photo1.png",pictures/"wrong type.txt")
    (pictures/"big.bmp").write_bytes(b"BM"+rng.randbytes(20<<20)); (pictures/"clip.mp4").write_bytes(struct.pack(">I",24)+b"ftypisom"+bytes(12)+struct.pack(">I",17<<20)+b"mdat"+rng.randbytes((17<<20)-8))
    chrome=root/"Users"/"kim"/"AppData"/"Local"/"Google"/"Chrome"/"User Data"/"Default"; chrome.mkdir(parents=True)
    con=sqlite3.connect(chrome/"History")
    con.executescript("create table urls(id integer primary key,url text,title text,visit_count integer,typed_count integer,last_visit_time integer,hidden integer);create table visits(id integer primary key,url integer,visit_time integer,from_visit integer,transition integer,visit_duration integer);create table downloads(id integer primary key,guid text,current_path text,target_path text,start_time integer,received_bytes integer,total_bytes integer,state integer,danger_type integer,end_time integer,opened integer,referrer text,tab_url text,mime_type text);create table keyword_search_terms(keyword_id integer,url_id integer,term text,normalized_term text);")
    con.executemany("insert into urls values(?,?,?,1,0,?,0)",[(n,f"https://example.com/{n}",f"쪽 {n}",13350000000000000+n*10**6) for n in range(1,3000)])
    con.executemany("insert into visits values(?,?,?,0,0,0)",[(n,n,13350000000000000+n*10**6) for n in range(1,3000)]); con.commit(); con.close()
    # A database whose last rows are in its write-ahead log only.
    wal=chrome/"wal-source"; con=sqlite3.connect(wal); con.execute("pragma journal_mode=wal"); con.executescript("create table cookies(host_key text,name text,value text,creation_utc integer,expires_utc integer,last_access_utc integer,path text,is_secure integer,is_httponly integer,encrypted_value blob)")
    con.executemany("insert into cookies values(?,?,'v',13350000000000000,13350000000000000,13350000000000000,'/',0,0,x'')",[(f"h{n}.example.com",f"n{n}") for n in range(50)]); con.commit()
    for s in ("","-wal"): shutil.copy(str(wal)+s,chrome/("Cookies"+s))
    con.close(); [Path(str(wal)+s).unlink(missing_ok=True) for s in ("","-wal","-shm")]
    from tests import test_kakaotalk_residue_memory as m
    page=m.page_with((300,m.MESSAGE_JSON))
    (root/"pagefile.sys").write_bytes(bytes(4096)+page+rng.randbytes(1<<20)+bytes(20<<20)+page)
    (root/"hiberfil.sys").write_bytes(m.synthetic_hiberfil()) if hasattr(m,"synthetic_hiberfil") else None
    (root/"swapfile.sys").write_bytes(page*3)

def system_files(root):
    """Logs, hives, Prefetch and link files of the build machine itself, out of a snapshot of its drive."""
    shadow=subprocess.run(["powershell","-NoProfile","-Command","$r=(Get-WmiObject -List Win32_ShadowCopy).Create('C:\\','ClientAccessible');(Get-WmiObject Win32_ShadowCopy|?{$_.ID -eq $r.ShadowID}).DeviceObject"],capture_output=True,text=True).stdout.strip()
    link=WORK/"shadow"; subprocess.run(["cmd","/c","mklink","/d",str(link),shadow+"\\"],check=True,capture_output=True); n=0
    for base,patterns in (("Windows/System32/config",("SYSTEM*","SOFTWARE*","SAM*","SECURITY*","DEFAULT*")),("Windows/System32/winevt/Logs",("*.evtx",)),("Windows/Prefetch",("*",)),("Windows/inf",("setupapi*.log",)),("Windows/appcompat/Programs",("*",)),
        ("Windows/System32/Tasks",("**/*",)),("ProgramData/Microsoft/Windows/Start Menu",("**/*.lnk",)),("Users",("*/NTUSER.DAT*","*/AppData/Local/Microsoft/Windows/UsrClass.dat*","*/AppData/Roaming/Microsoft/Windows/Recent/**/*")),("Windows/System32/sru",("*",)),("Windows/System32/LogFiles",("**/*.log",)),("$Recycle.Bin",("**/*",))):
        for pattern in patterns:
            for p in sorted((link/base).glob(pattern)):
                try:
                    if p.is_file() and p.stat().st_size<80<<20 and n<2500:
                        t=Path(root)/p.relative_to(link); t.parent.mkdir(parents=True,exist_ok=True); shutil.copy2(p,t); n+=1
                except OSError: pass
    print("SYSTEM FILES",n); os.rmdir(link)

def windows_volume(name,mb,make,*,e01=False,fs="ntfs",**options):
    import volumes as v
    vol=v.WinVolume(WORK,name,mb,fs=fs,**options)
    try: make(vol.root); vol.image(WORK/"volume.raw")
    finally: vol.close()
    raw=vol.whole_disk(WORK/f"{name}.dd"); (WORK/"volume.raw").unlink()
    if not e01: return raw
    image=WORK/f"{name}.E01"; write_e01(image,raw.read_bytes()); raw.unlink(); return image

def generated():
    from tests.ntfs_volume_gen import VolumeBuilder, build_disk_image
    for seed in (4,11):
        raw=WORK/"g.raw"; image=WORK/f"generated{seed}.E01"; builder=VolumeBuilder(seed)
        build_disk_image(raw,bulk_files=300,bulk_dirs=6,seed=seed,collisions=True,case_twins=True,pe_fixture=True,builder=builder)
        data=raw.read_bytes(); write_e01(image,data); ways(image,f"generated {seed}")
    chunk=32768
    # A chunk of the image that does not hold its checksum, sectors the acquisition could not read, and an image that lacks its end.
    for name,options in (("damaged chunk",{"damaged_chunk":len(data)//chunk*2//3}),("unread sectors",{"read_errors":[(len(data)//512//2,64)]})):
        write_e01(image,data,**options); ways(image,f"generated, {name}")
    write_e01(image,data); ways(image,"generated, mode recovery and carving",mode="recovery",args=("--carve",))
    short=WORK/"short.dd"; short.write_bytes(data[:len(data)*3//4//512*512]); ways(short,"generated, end missing")
def real():
    import volumes as v
    def make(root): v.fill(root,4000,folders=120,seed=3); v.sparse_and_compressed(root,big=600<<20)
    ways(windows_volume("real",1000,make),"made by Windows, raw")
    ways(windows_volume("real-e01",200,lambda r:v.fill(r,1500,seed=8),e01=True),"made by Windows, E01")
    for p in WORK.glob("real*"): p.unlink()
def rich():
    def make(root): documents(root); system_files(root)
    image=windows_volume("rich",1500,make); ways(image,"documents and system files")
    ways(image,"documents and system files, hacking mode, memory files and copies of the hits",mode="hacking",args=("--memory-residue","--extract"))
def others():
    import volumes as v
    if os.name=="nt":
        for fs in ("fat32","exfat"): ways(windows_volume(fs,300,lambda r:v.fill(r,800,seed=6),fs=fs),f"{fs} made by Windows")
        return
    mount=WORK/"mnt"; mount.mkdir(exist_ok=True)
    for fs,command in (("ext4",["mke2fs","-q","-t","ext4","-F"]),("vfat",["mkfs.vfat","-F","32"]),("exfat",["mkfs.exfat"]),("ntfs",["mkntfs","-F","-Q"])):
        image=WORK/f"{fs}.dd"
        with image.open("wb") as f: f.truncate(200<<20)
        v.run(*command,str(image)); v.run("sudo","mount","-t",fs if fs!="ntfs" else "ntfs-3g","-o","loop"+("" if fs=="ext4" else f",uid={os.getuid()}"),str(image),str(mount))
        try: v.run("sudo","chmod","777",str(mount),check=False); v.fill(mount,600,seed=6,windows=False)
        finally: v.run("sync"); v.run("sudo","umount",str(mount))
        part(lambda: ways(image,f"{fs} made by Linux")); image.unlink()
def cost():
    import volumes as v
    def make(root):
        v.fill(root,25_000,folders=400,seed=5); rng=random.Random(1)
        for n in range(8): (root/f"large{n}.bin").write_bytes(rng.randbytes(64<<20)*5)
        system_files(root); documents(root)
    image=windows_volume("cost",4500,make); ways(image,"4.4 GB",repeat=3)

for body in map(globals().__getitem__,sys.argv[3].split(",")): part(body)
print("DISK LEFT GB",shutil.disk_usage(WORK).free>>30)
