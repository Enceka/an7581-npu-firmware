"""Execute the candidate's real RV32 paths, including ownership and chain interleavings."""
from pathlib import Path
import argparse,hashlib,io,json,struct,sys
from itertools import product
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.riscv_const import UC_RISCV_REG_A0
from stock_mailbox_diff import FirmwarePair,COMMAND,FIXTURE,HOST_RX,HOST_RX_RING_BASES,HOST_RX_DESTINATION,HOST_RX_DMA,SRAM
from native_pairs_diff import Native
from wlan_cpu_gate_diff import flagged,run as gate_run
from native_fe_diff import run as fe_run
RETRY=0xfffffffe
BUSY=0xfffffffd
INVALID=0xffffffff

def word(t,a):return int.from_bytes(t.r.cpu.mem_read(a,4),'little')

class Trial(Native):
    def __init__(self,pair,sticky=True,wrapped=False,stall_on=0):
        super().__init__(pair)
        self.s=pair.symbols;self.logs=[];self.publications=[];self.reads=[];self.instructions=0
        pair.map_host_rx_rings(self.r)
        pair.host_rx_dma_fixture(self.r,self.logs,None,shared_source=True,destination_size=0x20000,stall_on=stall_on)
        self.index=511 if wrapped else 5
        for q in (0,1):
            self.r.word(self.producer(q),self.index)
            for i in range(512):self.r.word(self.host(q,i)+12,HOST_RX_DESTINATION+q*0x10000+(i%16)*2048)
            direct=self.s['wifi_rx_direct']+q*16
            count=256 if q else 128
            idx=count-1 if wrapped else 4
            self.r.cpu.mem_write(direct+4,struct.pack('<II',idx,idx))
            chain=self.s['wifi_rx_fragments']+q*24
            idx=127 if wrapped else 4
            self.r.cpu.mem_write(chain+4,struct.pack('<II',idx,idx))
        if sticky:assert flagged(self)==(0,63)
        self.r.cpu.hook_add(UC_HOOK_MEM_WRITE,lambda cpu,access,a,size,v,_:self.publications.append((a,size,v)),begin=HOST_RX+0x180,end=HOST_RX+0x19f)
        self.r.cpu.hook_add(UC_HOOK_MEM_READ,lambda cpu,access,a,size,v,_:self.reads.append(a),begin=self.host(0,0),end=self.host(1,511)+23)
        self.r.cpu.hook_add(UC_HOOK_CODE,lambda *args:setattr(self,'instructions',self.instructions+1))
    def host(self,q,index):return COMMAND | (HOST_RX_RING_BASES[q]&0x3fffffff)+(index%512)*24
    def producer(self,q):return HOST_RX+0x188+q*16
    def starts(self):return [x for x in self.logs if x[0]==HOST_RX_DMA+0x38]
    def direct(self,q):
        p=self.take(selector=q)
        self.r.cpu.mem_write(FIXTURE,p['packet'])
        assert self.r.call(self.s['npu_wifi_rx_enqueue_host'],q,FIXTURE,0,0,0)==1
        p['work']=self.s['wifi_rx_direct']+q*16
        p['slot']=self.word(p['work'])+self.word(p['work']+8)*16
        return p
    def chain(self,q,wrapped=False):
        lengths=(1001,430,390)
        cursor=self.s['wifi_rx_cursors']+q*20
        self.r.word(cursor+8,3 if wrapped else 0)
        ids=[];payloads=[]
        for i,length in enumerate(lengths):
            idx=((3 if wrapped else 0)+i)%4
            pool=self.s['wifi_rx_rings']+q*1540
            buffer=int.from_bytes(self.r.cpu.mem_read(pool+4+idx*2,2),'little')
            source=0x52a00000+buffer*2048
            payload=bytes((j+17*i+q*13)%256 for j in range(length))
            self.r.cpu.mem_write(source,payload)
            control=0x80000000|(0x40000000 if i==2 else 0)|(length<<16)
            self.r.word(self.bases[q]+idx*16+4,control)
            ids.append(buffer);payloads.append(payload)
        assert self.r.call(self.s['npu_wifi_rx_process_chain'],q,step_limit=100000)==1
        work=self.s['wifi_rx_fragments']+q*24
        start=self.word(work+8)
        slots=[self.word(work)+((start+i)%128)*12 for i in range(3)]
        return dict(ids=ids,payloads=payloads,work=work,slots=slots,start=start)
    def snapshot(self,work,slots,ids):
        return (bytes(self.r.cpu.mem_read(work,24 if len(ids)>1 else 16)),
                [bytes(self.r.cpu.mem_read(slot,12 if len(ids)>1 else 16)) for slot in slots],
                self.word(self.s['wifi_pool_write']),
                [(self.word(self.s['wifi_rx_queued']+i//32*4)>>(i%32))&1 for i in ids])
    def drain(self,q,chain=False):return self.r.call(self.s['npu_wifi_rx_drain_chain_host' if chain else 'npu_wifi_rx_drain_host'],q,step_limit=200000)
    def check_chain_payload(self,q,c,at=None):
        at=self.index if at is None else at
        for i,payload in enumerate(c['payloads']):
            slot=self.host(q,at+i);control,info=struct.unpack('<II',self.r.cpu.mem_read(slot,8))
            dest=self.word(slot+12)
            assert bytes(self.r.cpu.mem_read(dest,len(payload)))==payload
            assert info==(3<<29)|((i+1)<<26)
            assert control==(int(i==2)<<29)|(1821<<15)|(len(payload)<<1)|1

def direct_busy(pair,q,wrapped,busy_kind='lookahead',release_retry=False):
    t=Trial(pair,wrapped=wrapped);p=t.direct(q)
    address=t.host(q,t.index+(2 if busy_kind=='lookahead' else 0));t.r.word(address,1)
    before=t.snapshot(p['work'],[p['slot']],[p['buffer']]);source=bytes(t.r.cpu.mem_read(p['source'],p['length']))
    before_ins=t.instructions;before_reads=len(t.reads)
    for i in range(32):
        actual=t.drain(q)
        assert actual==RETRY,('busy must preserve and RETRY',actual)
        assert t.snapshot(p['work'],[p['slot']],[p['buffer']])==before
        assert not t.starts()
        assert bytes(t.r.cpu.mem_read(p['source'],p['length']))==source
    loops_ins=t.instructions-before_ins;loops_reads=len(t.reads)-before_reads
    assert loops_reads==32*(1 if busy_kind=='lookahead' else 2),loops_reads
    doorbells=len(t.publications)
    assert doorbells==(64 if busy_kind=='lookahead' else 0),doorbells
    t.r.word(address,0)
    if release_retry:t.r.blocked_semaphores.add(28)
    status=t.drain(q)
    if release_retry:
        assert status==RETRY and len(t.starts())==1
        assert t.word(p['work']+12)==1
        for i in range(3):assert t.drain(q)==RETRY and len(t.starts())==1
        t.r.blocked_semaphores.remove(28);status=t.drain(q)
    assert status==1 and t.drain(q)==0 and len(t.starts())==1
    assert t.word(t.producer(q))==(t.index+1)%512
    assert t.word(t.s['wifi_pool_write'])==1
    assert t.word(p['slot'])==0xffffffff
    assert t.r.call(t.s['npu_wifi_rx_return'],p['buffer'])==INVALID
    dest=t.word(t.host(q,t.index)+12)
    assert bytes(t.r.cpu.mem_read(dest,p['length']))==source
    return dict(selector=q,wrapped=wrapped,busy_kind=busy_kind,release_retry=release_retry,loops=32,reads=loops_reads,producer_writes=doorbells,max_average_rv32_instructions=loops_ins/32)

def chain_preflight(pair,q,wrapped):
    t=Trial(pair,wrapped=wrapped);c=t.chain(q,wrapped)
    t.r.cpu.mem_write(t.s['wifi_rx_error_retries'],struct.pack('<H',65535))
    busy=t.host(q,t.index+4);t.r.word(busy,1)
    before=t.snapshot(c['work'],c['slots'],c['ids']);reads_before=len(t.reads)
    for i in range(16):
        assert t.drain(q,True)==RETRY
        assert t.snapshot(c['work'],c['slots'],c['ids'])==before
        assert not t.starts() and t.word(c['work']+16)==0
    reads=len(t.reads)-reads_before
    assert reads==16*7,reads
    t.r.word(busy,0)
    assert t.drain(q,True)==1 and t.drain(q,True)==0
    assert len(t.starts())==3 and t.word(t.s['wifi_pool_write'])==3
    t.check_chain_payload(q,c)
    return dict(selector=q,wrapped=wrapped,loops=16,reads=reads,configured_retry_limit=65535)

def chain_interleave(pair,q,wrapped,release_lock=False):
    t=Trial(pair,wrapped=wrapped);c=t.chain(q,wrapped);direct=t.direct(q);other=t.direct(q^1)
    busy=t.host(q,t.index+3);calls=[]
    def inject(cpu,address,size,_):
        calls.append(address)
        if len(calls)==2:t.r.word(busy,1)
    if release_lock:t.r.blocked_semaphores.add(28);h=None
    else:
        sub=t.s['npu_wifi_host_rx_submit_retries'];h=t.r.cpu.hook_add(UC_HOOK_CODE,inject,begin=sub,end=sub)
    assert t.drain(q,True)==RETRY
    if h:t.r.cpu.hook_del(h)
    assert len(t.starts())==1 and t.word(c['work']+16)==(3 if release_lock else 2)
    assert t.word(c['work']+12)==(1 if release_lock else 0)
    before=t.snapshot(direct['work'],[direct['slot']],[direct['buffer']])
    t.r.word(busy,0)
    for i in range(3):
        assert t.drain(q)==RETRY
        assert t.snapshot(direct['work'],[direct['slot']],[direct['buffer']])==before
        assert len(t.starts())==1
    if release_lock:t.r.blocked_semaphores.remove(28)
    assert t.drain(q^1)==1 and len(t.starts())==2
    assert t.drain(q,True)==1 and len(t.starts())==4
    t.check_chain_payload(q,c)
    assert t.drain(q)==1 and len(t.starts())==5
    assert t.word(t.producer(q))==(t.index+4)%512
    assert t.word(t.s['wifi_pool_write'])==5
    for bid in c['ids']+[direct['buffer'],other['buffer']]:assert t.r.call(t.s['npu_wifi_rx_return'],bid)==INVALID
    return dict(selector=q,wrapped=wrapped,release_lock=release_lock,dma_submissions=5)


def runtime_interleave(pair,q):
    t=Trial(pair,wrapped=True);c=t.chain(q,True);direct=t.direct(q);other=t.direct(q^1)
    busy=t.host(q,t.index+3);calls=[]
    def inject(cpu,address,size,_):
        if cpu.reg_read(UC_RISCV_REG_A0)==q:
            calls.append(address)
            if len(calls)==2:t.r.word(busy,1)
    def reclaim(cpu,address,size,_):
        if cpu.reg_read(UC_RISCV_REG_A0)==q:t.r.word(busy,0)
    sub=t.s['npu_wifi_host_rx_submit_retries'];drain=t.s['npu_wifi_rx_drain_host']
    h=t.r.cpu.hook_add(UC_HOOK_CODE,inject,begin=sub,end=sub)
    h2=t.r.cpu.hook_add(UC_HOOK_CODE,reclaim,begin=drain,end=drain)
    t.r.hart=3
    t.r.call(t.s['npu_wifi_runtime_step'],3,step_limit=200000)
    t.r.cpu.hook_del(h);t.r.cpu.hook_del(h2)
    assert len(t.starts())==2 and t.word(c['work']+16)==2
    assert t.word(direct['slot'])==direct['buffer']
    assert t.word(t.producer(q))==(t.index+1)%512
    t.r.call(t.s['npu_wifi_runtime_step'],3,step_limit=200000)
    assert len(t.starts())==5 and t.word(c['work']+16)==0
    t.check_chain_payload(q,c)
    assert t.word(t.producer(q))==(t.index+4)%512
    assert t.word(t.s['wifi_pool_write'])==5
    return dict(selector=q,runtime_hart=3,iterations=2,dma_submissions=5)

def busy_after_dma_stall(pair):
    results=[]
    for q in (0,1):
        t=Trial(pair,stall_on=1)
        first=t.direct(q)
        second=t.direct(q^1)
        assert t.drain(q)==4 and len(t.starts())==1
        busy=t.host(q^1,t.index+2)
        t.r.word(busy,1)
        before=t.snapshot(second['work'],[second['slot']],[second['buffer']])
        for _ in range(8):
            assert t.drain(q^1)==RETRY and len(t.starts())==1
            assert t.snapshot(second['work'],[second['slot']],[second['buffer']])==before
        t.r.word(busy,0)
        assert t.drain(q^1)==4 and t.drain(q^1)==4 and len(t.starts())==1
        assert t.word(t.s['wifi_pool_write'])==0
        assert t.word(t.producer(q))==t.index and t.word(t.producer(q^1))==t.index
        results.append(dict(stalled_selector=q,busy_selector=q^1,busy_calls=8,dma_submissions=1))
    return results


def failures(pair):
    checks=[]
    for sticky,q in product((False,True),(0,1)):
        t=Trial(pair,sticky=sticky);p=t.direct(q);t.r.word(t.host(q,t.index)+12,0)
        assert t.drain(q)==2 and t.word(t.s['wifi_pool_write'])==1 and not t.starts()
        t=Trial(pair,sticky=sticky,stall_on=1);p=t.direct(q)
        for i in range(2):assert t.drain(q)==4
        assert len(t.starts())==1 and t.word(t.s['wifi_pool_write'])==0
        checks.append(['direct invalid destination and timeout',sticky,q])
    for mode in ('malformed','invalid_destination','timeout'):
      for q in (0,1):
        t=Trial(pair,stall_on=2 if mode=='timeout' else 0);c=t.chain(q)
        if mode=='malformed':t.r.cpu.mem_write(c['slots'][1]+8,b'\x81')
        elif mode=='invalid_destination':t.r.word(t.host(q,t.index+1)+12,0)
        status=t.drain(q,True)
        if mode=='malformed':assert status==INVALID and not t.starts() and t.word(t.s['wifi_pool_write'])==0
        elif mode=='invalid_destination':assert status==2 and not t.starts() and t.word(t.s['wifi_pool_write'])==3
        else:
            assert status==4 and t.drain(q,True)==4 and len(t.starts())==2 and t.word(t.s['wifi_pool_write'])==1
            d=t.direct(q);assert t.drain(q)==RETRY
            other=t.direct(q^1);assert t.drain(q^1)==4
        checks.append([mode,q])
    low_level_invalid(pair);pair.host_rx_dma_timeout()
    return checks


def low_level_invalid(pair):
    _,r=pair.host_rx_fixture();s=pair.symbols
    q0,q1=HOST_RX+0x180,HOST_RX+0x190
    for register,bad,good in ((q1,0,HOST_RX_RING_BASES[1]),(q0,0,HOST_RX_RING_BASES[0]),(q0,0xbffff000,HOST_RX_RING_BASES[0]),(q1,HOST_RX_RING_BASES[0]+4,HOST_RX_RING_BASES[1]),(q1,HOST_RX_RING_BASES[1]+1,HOST_RX_RING_BASES[1]),(q1+4,511,512)):
        r.word(register,bad);assert r.call(s['npu_wifi_host_rx_import'])==INVALID;r.word(register,good)
    assert r.call(s['npu_wifi_host_rx_import'])==0
    def fragment(total=64,length=64,last=1):r.cpu.mem_write(FIXTURE,struct.pack('<IIIHHB3x',0x12a00000,0,0,total,length,last))
    fragment();submit=s['npu_wifi_host_rx_submit']
    assert r.call(submit,2,FIXTURE)==INVALID and r.call(submit,0,0)==INVALID
    for args in ((0,0,0),(64,65,1),(0x4000,64,0),(64,64,2),(3600,3501,0)):
        fragment(*args);assert r.call(submit,0,FIXTURE)==INVALID
    fragment();r.word(q0+8,512);assert r.call(submit,0,FIXTURE)==INVALID;r.word(q0+8,0)
    slot=COMMAND|(HOST_RX_RING_BASES[0]&0x3fffffff);r.word(slot,0x12345679)
    assert r.call(submit,0,FIXTURE)==BUSY and bytes(r.cpu.mem_read(slot,4))==struct.pack('<I',0x12345679)
    group=s['npu_wifi_host_rx_check_group']
    for q,count in ((2,1),(0,0),(0,511)):
        assert r.call(group,q,count)==INVALID
    assert r.call(group,0,1)==BUSY
    r.word(slot,0);assert r.call(group,0,1)==INVALID
    r.word(slot+12,HOST_RX_DESTINATION)
    for source in (0,0xfffffff0):
        fragment();r.word(FIXTURE,source);assert r.call(submit,0,FIXTURE)==INVALID
    fragment();r.word(slot+12,0xfffffff0);assert r.call(submit,0,FIXTURE)==INVALID
    assert bytes(r.cpu.mem_read(slot,12))==bytes(12)
    assert bytes(r.cpu.mem_read(q0+8,4))==bytes(4)

def original_behavior(pair):
    original_rings=pair.wifi_rx_rings
    def with_native_semaphore(*args,**kwargs):
        stock,rebuilt,bases=original_rings(*args,**kwargs)
        rebuilt.semaphore_indices=tuple(set(rebuilt.semaphore_indices)|(set((18,27))))
        return stock,rebuilt,bases
    pair.wifi_rx_rings=with_native_semaphore
    cases=0
    for q,wrapped,behavior,metadata in product((0,1),(False,True),('normal','host_busy','work_busy','dma_stall','release_retry'),(0,1)):
        pair.wifi_rx_work(q,wrapped,behavior,metadata);cases+=1
    for q,wrapped in product((0,1),(False,True)):
        for mode in ('normal','late_host_busy','late_dma_stall','chain_release_retry'):
            pair.wifi_rx_chain(q,wrapped,(1001,430,390),mode);cases+=1
        for retry in (('host',0,None),('host',1,2),('submit',0,None),('submit',1,2)):
            pair.wifi_rx_chain(q,wrapped,(1001,430,390),retry=retry);cases+=1
    pair.wifi_rx_rings=original_rings
    return cases

def load_pair(elf,firmware,data):
    return FirmwarePair(firmware.read_bytes(),data.read_bytes(),ELFFile(io.BytesIO(elf.read_bytes())))


def run(pair):
    result=dict(passed=False)
    result['direct']=[direct_busy(pair,q,w,k,l) for q,w,k,l in product((0,1),(False,True),('lookahead','current'),(False,True))]
    result['chain_preflight']=[chain_preflight(pair,q,w) for q,w in product((0,1),(False,True))]
    result['chain_interleave']=[chain_interleave(pair,q,w,l) for q,w,l in product((0,1),(False,True),(False,True))]
    result['runtime_interleave']=[runtime_interleave(pair,q) for q in (0,1)]
    result['busy_after_dma_stall']=busy_after_dma_stall(pair)
    result['failure_controls']=failures(pair)
    result['nonsticky_regression_cases']=original_behavior(pair)
    result['gate']=gate_run(pair)
    result['native_fe']=fe_run(pair)
    result['passed']=True
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('firmware','data','elf','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--baseline-elf',type=Path)
    args=parser.parse_args()
    pair=load_pair(args.elf,args.firmware,args.data)
    result=run(pair)
    result['elf_sha256']=hashlib.sha256(args.elf.read_bytes()).hexdigest()
    if args.baseline_elf:
        baseline=load_pair(args.baseline_elf,args.firmware,args.data)
        try:
            direct_busy(baseline,0,False)
        except AssertionError as error:
            result['negative_control']=dict(detected=True,failure=str(error),
                elf_sha256=hashlib.sha256(args.baseline_elf.read_bytes()).hexdigest())
        else:
            raise AssertionError('baseline unexpectedly passed the new backpressure requirement')
    args.output.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(passed=True,output=str(args.output))))


if __name__=='__main__':
    main()
