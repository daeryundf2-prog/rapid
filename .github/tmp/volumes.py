"""Make real NTFS volumes (Windows itself, mkntfs and ntfs-3g) and read them as raw images. Synthetic content only."""
from __future__ import annotations
import ctypes, os, random, string, subprocess, sys, threading, time
from pathlib import Path

def run(*command, check=True, **options):
    done = subprocess.run(command, capture_output=True, text=True, errors="replace", **options)
    if check and done.returncode:
        raise RuntimeError(f"{command}: {done.returncode}\n{done.stdout[-1500:]}\n{done.stderr[-1500:]}")
    return done.stdout

def diskpart(text):
    done = subprocess.run(["diskpart"], input=text + "\nexit\n", capture_output=True, text=True, errors="replace")
    if done.returncode: raise RuntimeError(done.stdout[-1500:])
    return done.stdout

def free_letter():
    return next(c for c in string.ascii_uppercase[::-1] if not os.path.exists(f"{c}:\\") and c not in "AB")

def create_4k(path, mb):
    class GUID(ctypes.Structure): _fields_=[("a",ctypes.c_uint32),("b",ctypes.c_uint16),("c",ctypes.c_uint16),("d",ctypes.c_ubyte*8)]
    class VST(ctypes.Structure): _fields_=[("id",ctypes.c_uint32),("vendor",GUID)]
    class P(ctypes.Structure): _fields_=[("version",ctypes.c_uint32),("unique",GUID),("size",ctypes.c_uint64),("block",ctypes.c_uint32),("sector",ctypes.c_uint32),("physical",ctypes.c_uint32),("parent",ctypes.c_wchar_p),("source",ctypes.c_wchar_p),("flags",ctypes.c_uint32),("pt",VST),("st",VST),("res",GUID)]
    ms=GUID(0xEC984AEC,0xA0F9,0x47E9,(ctypes.c_ubyte*8)(0x90,0x1F,0x71,0x41,0x5A,0x66,0x34,0x5B))
    kind=VST(3,ms); p=P(); p.version=2; p.size=mb<<20; p.sector=4096; p.physical=4096
    handle=ctypes.c_void_p()
    code=ctypes.WinDLL("virtdisk").CreateVirtualDisk(ctypes.byref(kind),ctypes.c_wchar_p(str(path)),0,None,0,0,ctypes.byref(p),None,ctypes.byref(handle))
    if code: raise OSError(code, "CreateVirtualDisk")
    ctypes.windll.kernel32.CloseHandle(handle)

class WinVolume:
    def __init__(self, folder, name, mb, *, unit=None, extra="", sector=512, fs="ntfs"):
        self.file = Path(folder)/f"{name}.{'vhdx' if sector==4096 else 'vhd'}"; self.letter=free_letter()
        if sector==4096: create_4k(self.file, mb)
        else: diskpart(f'create vdisk file="{self.file}" maximum={mb} type=fixed')
        diskpart(f'select vdisk file="{self.file}"\nattach vdisk\ncreate partition primary align=2048\nassign letter={self.letter}')
        command=["cmd","/c","format",f"{self.letter}:",f"/fs:{fs}","/q","/y","/v:"]+([f"/a:{unit}"] if unit else [])+extra.split()
        run(*command, input="\n"); self.root=Path(f"{self.letter}:\\")
    def image(self, out, *, live=False):
        """The sectors of the volume; locked and dismounted first unless ``live``."""
        from ctypes import wintypes
        k=ctypes.WinDLL("kernel32",use_last_error=True); k.CreateFileW.restype=wintypes.HANDLE
        h=k.CreateFileW(f"\\\\.\\{self.letter}:",0xC0000000 if not live else 0x80000000,3,None,3,0x20000000,None)
        if h in (None, ctypes.c_void_p(-1).value): raise ctypes.WinError(ctypes.get_last_error())
        h=wintypes.HANDLE(h); got=wintypes.DWORD()
        def control(code,out_size=0):
            buf=ctypes.create_string_buffer(max(out_size,1))
            if not k.DeviceIoControl(h,code,None,0,buf,out_size,ctypes.byref(got),None): raise ctypes.WinError(ctypes.get_last_error())
            return buf.raw
        if not live:
            for _ in range(50):
                try: control(0x90018); break
                except OSError: time.sleep(.2)
            else: raise OSError("not locked")
            control(0x90020)
        control(0x90083)  # extended DASD I/O: the last sector too
        size=int.from_bytes(control(0x7405C,8),"little")
        step=4<<20; buffer=ctypes.create_string_buffer(step)
        with open(out,"wb") as f:
            left=size
            while left:
                n=min(step,left)
                if not k.ReadFile(h,buffer,n,ctypes.byref(got),None) or not got.value: raise ctypes.WinError(ctypes.get_last_error())
                f.write(buffer.raw[:got.value]); left-=got.value
        k.CloseHandle(h); self.volume=out; return out
    def close(self):
        diskpart(f'select vdisk file="{self.file}"\ndetach vdisk'); self.disk=self.file
    def whole_disk(self, out):
        """A fixed VHD is the raw disk and a 512 byte footer."""
        with open(self.file,"rb") as f:
            f.seek(446); entry=f.read(16); start=int.from_bytes(entry[8:12],"little")*512; f.seek(start); boot=f.read(512); f.seek(0); wrong=first=0; at=start
            with open(self.volume,"rb") as v:
                f.seek(start)
                while a:=v.read(1<<16):
                    b=f.read(len(a))
                    if a!=b: wrong+=1; first=first or at
                    at+=len(a)
        print("DISK FILE",self.file.name,"partition at",start,"boot sector there:",boot[3:11],"blocks of 64 KB that differ from the volume:",wrong,"first at",first,flush=True)
        os.replace(self.file,out); os.truncate(out, os.path.getsize(out)-512); return out

KOREAN=["보고서","계약서 최종","사진첩","회의록","견적서","가나다라마바사"]
def fill(root, files, *, seed=1, folders=40, top=60_000, delete=0.08, windows=None):
    """Small files, deep folders, Korean names, deleted files, streams, hard links, sparse and compressed files."""
    windows = os.name=="nt" if windows is None else windows
    rng=random.Random(seed); root=Path(root); made=[]
    places=[root]
    for n in range(folders):
        base=rng.choice(places[-12:]); d=base/f"{rng.choice(KOREAN)} {n}"
        if len(str(d))>170: d=root/f"d{n}"
        d.mkdir(); places.append(d)
    deep=root/"deep"; deep.mkdir()
    for n in range(20): deep=deep/f"층{n}"; deep.mkdir()
    (deep/"바닥.txt").write_text("깊은 폴더", encoding="utf-8")
    extensions=["txt","log","jpg","docx","dat","xml","exe","db"]
    for n in range(files):
        size=rng.choice((0,40,300,600,800,2500,9000,min(top,30_000),top)); ext=rng.choice(extensions)
        p=rng.choice(places)/f"{rng.choice(KOREAN) if n%3==0 else 'file'}-{n:06d}.{ext}"
        data=(b"word %d 1234567890 "%n)*(size//16+1) if n%2 else rng.randbytes(size)
        if n%7==0 and size>400: data=b"\xff\xd8\xff\xe0"+data
        try: p.write_bytes(data[:size])
        except OSError: break
        made.append(p)
        if rng.random()<delete: made.pop(rng.randrange(len(made))).unlink()
    for n,p in enumerate(rng.sample(made,min(len(made),30))):
        try: os.link(p, root/f"hard link {n}.bin")
        except OSError: pass
        t=1_500_000_000+n*86_400; os.utime(p,(t,t+5))
        if windows:
            try:
                with open(f"{p}:Zone.Identifier","wb") as f: f.write(b"[ZoneTransfer]\r\nZoneId=3\r\n")
                with open(f"{p}:big","wb") as f: f.write(rng.randbytes(min(top,20_000)))
            except OSError: pass
    return made

def sparse_and_compressed(root, big=5<<30):
    root=Path(root); p=root/"sparse.bin"; p.write_bytes(b"start")
    if os.name=="nt":
        run("fsutil","sparse","setflag",str(p))
        with open(p,"r+b") as f: f.seek(big); f.write(b"end")
        c=root/"compressed.txt"; c.write_bytes(b"line of text that compresses well\r\n"*20_000)
        run("compact","/c",str(c),check=False)
    else:
        with open(p,"r+b") as f: f.seek(big); f.write(b"end")
