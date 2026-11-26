"""Execute real RV32 WAIT timeout without releasing retained native ownership."""
import argparse, hashlib, io, json, struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from stock_mailbox_diff import FirmwarePair
from native_fe_diff import Wired, packet

def run(pair):
    results=[]
    for wrap in [False,True]:
        for blocked in ['command','packet','txslots','native_lock']:
            for recover in [False,True]:
                t=Wired(pair);t.arm();assert t.command(1)==(0,63)
                assert t.command(1,token=2,slot=1,src=0,dst=1,swcid=4,dwcid=3)==(0,63)
                if wrap:t.tick=0xfffffff0
                start=t.tick
                payload=packet(6,tcp=True,size=1514)
                t.inject(payload);assert t.step()==1 and t.phase()==6
                state=t.word('native_state')
                read=lambda offset:int.from_bytes(t.r.cpu.mem_read(state+offset,4),'little')
                assert read(56)==1 and read(30204)==1
                if blocked!='command':t.consume()
                if blocked in ['txslots','native_lock']:t.emit()
                if blocked=='txslots':t.slots=7
                if blocked=='native_lock':t.r.blocked_semaphores.add(27)
                t.tick=(start+99)&0xffffffff
                assert t.step()==1 and t.phase()==6 and t.completion()[8]==0
                assert read(56)==1 and read(30204)==1
                if recover:
                    if blocked=='command':t.consume();t.emit()
                    elif blocked=='packet':t.emit()
                    elif blocked=='txslots':t.slots=8
                    else:t.r.blocked_semaphores.clear()
                    assert t.step()==0 and t.phase()==0
                    assert read(56)==0 and read(30204)==0 and t.completion()[0]==0
                    assert t.command(6)==(0,63)
                else:
                    assert t.step()==0xffffffff and t.phase()==5
                    assert read(56)==1 and read(30204)==1
                    assert t.completion()[0]==1 and t.completion()[8]==1
                    assert t.completion()[6]==1 and t.completion()[7]==0
                    assert t.control()[2]==1
                    t.r.blocked_semaphores.clear()
                    assert t.command(6)==(-5,63) and t.command(5,epoch=2)==(-5,63)
                    for _ in range(3):assert t.step()==0xffffffff
                    assert read(56)==1 and t.completion()[8]==1
                    # FLUSH closes every producer even after FE fault, preserving busy refs.
                    assert t.command(3)==(-11,63)
                    assert read(60)==0 and read(124)==0 and read(56)==1 and read(30204)==1
                    assert t.command(3)==(-11,63)
                    assert read(56)==1 and t.completion()[0]==1
                results.append(dict(wrap=wrap,blocked=blocked,recovered_before_deadline=recover))
    return dict(passed=True,cases=len(results),timeout_ms=1000,retains_pair_reference_on_fault=True,
                preserves_inflight_and_completion_count=True,health_probe_reports_EIO=True,
                flush_after_fault_closes_active_and_retains_busy_refs=True,
                successful_completion_wins_at_deadline=True,counter_wrap=True,results=results)

def main():
    p=argparse.ArgumentParser()
    for n in ['firmware','data','elf','output']:p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();elf=a.elf.read_bytes();pair=FirmwarePair(a.firmware.read_bytes(),a.data.read_bytes(),ELFFile(io.BytesIO(elf)))
    r=run(pair);r['elf_sha256']=hashlib.sha256(elf).hexdigest();a.output.write_text(json.dumps(r,indent=2)+'\n');print(json.dumps(r))
if __name__=='__main__':main()
