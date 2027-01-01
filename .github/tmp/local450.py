import io, json, os, random, struct, sys, tempfile, shutil
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, os.getcwd())
import tests.ntfs_volume_gen as g
from rapidtriage.core import e01_native
def extract(image, engine, out):
    with patch.dict(os.environ, {"RAPIDTRIAGE_E01_EXTRACT_ENGINE": engine, "RAPIDTRIAGE_NATIVE_MIN_FREE_GB":"0"}):
        return e01_native.extract_e01_native(image, [image], out/"fs", system_dir=out/"system", raw=True)
def facts(r, out):
    return (r["stats"]["files"], r["stats"]["errors"], r["stats"].get("mft_records_not_there",0), r["existing_files"].get("records_not_in_place",0), r["existing_files"].get("error"), r["deleted_files"].get("counts"), (out/"system/MFT.bin").stat().st_size if (out/"system/MFT.bin").exists() else None)
mode, lo, hi = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
alarms=diff=n=big=refused=told=changed=silent=0
for seed in range(lo, hi):
    rng=random.Random(seed)
    with tempfile.TemporaryDirectory() as t:
        t=Path(t); img=t/"d.raw"
        b=g.VolumeBuilder(seed)
        try: info=g.build_disk_image(img, bulk_files=rng.choice([10,40,150,400]), bulk_dirs=rng.choice([2,5,9]), seed=seed, collisions=rng.random()<.3, case_twins=rng.random()<.3, builder=b)
        except ValueError: continue
        if mode=="intact":
            res={e: facts(extract(img,e,t/e),t/e) for e in ("python","rust")}
            n+=1; alarms+= any(r[2] or r[3] or r[4] for r in res.values()); diff+= res["python"]!=res["rust"]
            if res["python"]!=res["rust"] or any(r[2] or r[3] for r in res.values()): print(seed,res)
        else:
            whole=img.read_bytes(); vol0=2048*512
            base=facts(extract(img,"rust",t/"base"),t/"base")
            for k in range(8):
                v=bytearray(whole); start=vol0+struct.unpack_from("<Q",v,vol0+0x30)[0]*g.CLUSTER
                data=start+v[start:start+1024].index(b"\x80\0\0\0")
                # 1-4 random byte changes in the boot geometry, $DATA sizes and the run list
                spots=[vol0+x for x in range(0x28,0x38)]+[data+x for x in range(0x18,0x48)]
                what=[]
                for _ in range(rng.randint(1,4)):
                    s=rng.choice(spots); v[s]=rng.randrange(256); what.append((s-vol0 if s<start else s-data, v[s]))
                if rng.random()<.2: v=v[:rng.randrange(len(v)//2,len(v))]; what.append("cut")
                img.write_bytes(bytes(v)); res={}
                for e in ("python","rust"):
                    o=t/f"{e}{k}"
                    try: res[e]=facts(extract(img,e,o),o)
                    except Exception as x: res[e]=(type(x).__name__,str(x)[:90])
                    for p in o.rglob("*"):
                        if p.is_file() and p.stat().st_size>len(whole)+g.CLUSTER: big+=1; print("BIG",seed,k,what,e,p.name,p.stat().st_size)
                    shutil.rmtree(o,ignore_errors=True)
                n+=1
                if res["python"]!=res["rust"] and min(map(len,res.values()))>2: diff+=1; print("DIFF",seed,k,what,res)
                r=res["rust"]
                if len(r)==2: refused+=1
                elif r!=base:
                    changed+=1
                    if r[1]>base[1] or r[2] or r[3] or r[4]: told+=1
                    else: silent+=1; print("SILENT",seed,k,what,base,r)
print(json.dumps(dict(mode=mode,n=n,alarms=alarms,diff=diff,big=big,refused=refused,changed=changed,told=told,silent=silent)))
