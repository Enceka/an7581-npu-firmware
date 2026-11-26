"""Execute real RV32 with command-field writes posted until an I/O fence."""
import argparse, hashlib, io, json
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE
from stock_mailbox_diff import FirmwarePair
from fe_generic_diff import Generic,frame

class Posted(Generic):
    def __init__(self,pair):
        self.posted=[];self.fenced_batches=0;self.reorder_failures=0
        super().__init__(pair)
        self.r.cpu.hook_add(UC_HOOK_CODE,self.instruction)
    def instruction(self,cpu,address,size,user):
        if size==4 and int.from_bytes(cpu.mem_read(address,4),'little')==0x0ff0000f:
            if self.posted:self.fenced_batches+=1
            for off,width,value in self.posted:super().write(cpu,off,width,value,None)
            self.posted=[]
    def write(self,cpu,off,width,value,user):
        if 0x1e4<=off<=0x1f8:
            self.posted.append((off,width,value));return
        if off==0x1e0 and self.posted:
            self.reorder_failures+=1
            raise RuntimeError('Doorbell became visible before posted command fields')
        super().write(cpu,off,width,value,user)

def run(pair,baseline):
    t=Posted(pair);cases=0
    for family in [4,6]:
        for size in ([50,60,71,72,100,1514,1518] if family==4 else [62,64,71,72,100,1514,1518]):
            payload=frame(family,size)
            address,desc=t.inject(payload);t.drain_one(payload,desc,address,backpressure=True);cases+=1
    # Invalid policy frame still publishes op2 through the same fence.
    payload=frame(4,64);address,desc=t.inject(payload,source=23)
    t.drain_one(payload,desc,address,forward=False,backpressure=True);cases+=1
    assert t.reorder_failures==0 and not t.posted and t.fenced_batches==len(t.published)
    u=Posted(baseline);payload=frame(6,1514);u.inject(payload)
    try:u.step()
    except RuntimeError as e:assert 'posted command fields' in str(e)
    else:raise AssertionError('Missing-fence baseline unexpectedly accepted')
    assert u.reorder_failures==1
    return dict(passed=True,packet_cases=cases,commands=len(t.published),fenced_command_batches=t.fenced_batches,
                missing_fence_baseline_rejected=True,posted_fields_visible_before_doorbell=True,
                no_txc_register_readback=True,model='Device can observe doorbell before unfenced posted parameter writes; fence drains parameter writes')

def main():
    p=argparse.ArgumentParser()
    for n in ['firmware','data','elf','baseline','output']:p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args()
    def pair(path):return FirmwarePair(a.firmware.read_bytes(),a.data.read_bytes(),ELFFile(io.BytesIO(path.read_bytes())))
    r=run(pair(a.elf),pair(a.baseline));r['elf_sha256']=hashlib.sha256(a.elf.read_bytes()).hexdigest();a.output.write_text(json.dumps(r,indent=2)+'\n');print(json.dumps(r))
if __name__=='__main__':main()
