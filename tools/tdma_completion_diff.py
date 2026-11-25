"""Execute rebuilt RV32 against two independent PPE completion FIFOs."""
import argparse
import hashlib
import io
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from stock_mailbox_diff import FirmwarePair, COMMAND, FIXTURE, HOST_RX_SOURCE, TDMA, TDMA_DONE, GLOBAL


def run(pair):
    cases=[]
    def fixture():
        stock, t, bases=pair.wifi_rx_rings(2,(1,0),(768,768),True)
        ring=pair.wifi_rx_tdma_prepare(stock,t)
        fifo=[[],[]]; reads=[]; pops=[]
        def read(cpu,access,address,size,value,_):
            for bank in range(2):
                done=TDMA_DONE+bank*0x1000
                if address==done+4:t.word(address,len(fifo[bank]))
                elif address==done:
                    reads.append(bank);t.word(address,fifo[bank][0][0] if fifo[bank] else 0x80000000)
                elif address==done-4:t.word(address,fifo[bank][0][1] if fifo[bank] else 0)
        def write(cpu,access,address,size,value,_):
            if address in (TDMA_DONE,TDMA_DONE+0x1000):
                bank=(address-TDMA_DONE)//0x1000
                assert value==0x40000000 and fifo[bank],(bank,value,fifo)
                pops.append(bank);fifo[bank].pop(0)
        for bank in range(2):
            done=TDMA_DONE+bank*0x1000
            t.cpu.hook_add(UC_HOOK_MEM_READ,read,begin=done-4,end=done+7)
            t.cpu.hook_add(UC_HOOK_MEM_WRITE,write,begin=done,end=done+3)
        def packet(selector,index=0):
            old=index+(0 if selector else 768)
            src=COMMAND|((HOST_RX_SOURCE+old*2048)&0x3fffffff)
            page=src&~4095
            if page not in mapped:t.cpu.mem_map(page,4096);mapped.add(page)
            data=bytearray(128);struct.pack_into('<H',data,0,128);data[13]=0x24 if selector else 0x23
            t.cpu.mem_write(src,bytes(data));t.word(bases[selector]+index*16+4,0xc0000000|(128<<16))
            assert t.call(pair.symbols['npu_wifi_rx_take_single'],selector,FIXTURE)==1
            t.word(TDMA+selector*16+12,100)
            assert t.call(pair.symbols['npu_wifi_rx_tdma_submit'],selector,FIXTURE,56)==1
            return old
        mapped=set()
        return stock,t,fifo,pops,reads,packet
    complete=pair.symbols['npu_wifi_rx_tdma_complete']
    for start in (0,0xffffffff,0x9c117d10):
        stock,t,_,_,_,_=fixture()
        # prepare() has already mapped FE; map PLIC separately for start().
        for address in (0x0c002000,0x0c003000):t.cpu.mem_map(address,4096)
        t.word(0x1fb50fe8,start);t.word(0x1fb51fe8,start^0x12345678)
        assert t.call(pair.symbols['npu_wifi_rx_tdma_start'],step_limit=100000)==0
        for bank,original in ((0,start),(1,start^0x12345678)):
            got=int.from_bytes(t.cpu.mem_read(0x1fb50fe8+0x1000*bank,4),'little')
            assert got==((original&0xfff300ff)|0x00190100),(bank,hex(got))
        cases.append('two-bank config '+hex(start))
    for bank in (0,1):
        for selector in (0,1):
            for behavior in ('release','unbound','host_full','pool_retry','duplicate','invalid_id'):
                stock,t,fifo,pops,reads,packet=fixture();old=packet(selector)
                work=int.from_bytes(stock.cpu.mem_read(GLOBAL+(0x2f3c if selector else 0x2dec),4),'little')
                flow=0x2123 if bank else 0x123
                released=behavior in ('release','pool_retry','duplicate','invalid_id')
                fifo[bank].append(((65535 if behavior=='invalid_id' else old)|(0x10000 if released else 0),0x170000|flow))
                if behavior=='host_full':t.cpu.mem_write(work+10,b'\x03')
                if behavior=='pool_retry':
                    t.blocked_semaphores.add(28)
                    assert t.call(complete)==0xfffffffe and not pops and len(fifo[bank])==1
                    t.blocked_semaphores.clear()
                result=t.call(complete)
                assert result==(2 if behavior in ('host_full','invalid_id') else 1),(bank,selector,behavior,result)
                assert pops==[bank] and not fifo[bank]
                if behavior=='unbound':
                    assert int.from_bytes(t.cpu.mem_read(work+4,2),'little')==flow
                    assert t.cpu.mem_read(work+11,1)==b'\x17'
                    assert int.from_bytes(t.cpu.mem_read(work+6,2),'little')==128
                if behavior=='duplicate':
                    fifo[bank].append((old|0x10000,0));assert t.call(complete)==2 and pops==[bank,bank]
                assert t.call(complete)==0
                cases.append(dict(bank=bank,selector=selector,behavior=behavior))
    # Both queues backlogged: each invocation alternates the chosen bank.
    _,t,fifo,pops,reads,packet=fixture()
    for i in range(4):
        fifo[i&1].append((packet(i&1,i//2)|0x10000,0))
    for _ in range(4):assert t.call(complete)==1
    assert pops==[0,1,0,1],pops
    cases.append('backlogged FIFO fairness 0,1,0,1')
    # A retry in bank0 advances first-choice state; bank1 runs next.
    _,t,fifo,pops,reads,packet=fixture()
    for bank in range(2):fifo[bank].append((packet(bank)|0x10000,0))
    t.blocked_semaphores.add(28);assert t.call(complete)==0xfffffffe
    t.blocked_semaphores.clear();assert t.call(complete)==1 and pops==[1]
    assert t.call(complete)==1 and pops==[1,0]
    cases.append('retry preserves FIFO and advances next bank')
    # A stale invalid head in bank0 permits valid bank1 work in the same call.
    _,t,fifo,pops,reads,packet=fixture()
    fifo[0].append((0x80000000,0));fifo[1].append((packet(1)|0x10000,0))
    assert t.call(complete)==1 and pops==[1] and len(fifo[0])==1
    cases.append('invalid FIFO head falls through to other bank')
    return cases


def main():
    p=argparse.ArgumentParser()
    for name in ('firmware','data','elf','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();blob=a.elf.read_bytes();pair=FirmwarePair(a.firmware.read_bytes(),a.data.read_bytes(),ELFFile(io.BytesIO(blob)))
    cases=run(pair);result=dict(passed=True,elf_sha256=hashlib.sha256(blob).hexdigest(),case_count=len(cases),cases=cases)
    a.output.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(dict(passed=True,case_count=len(cases))))
if __name__=='__main__':main()
