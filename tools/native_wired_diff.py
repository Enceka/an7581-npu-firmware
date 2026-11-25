"""Run real RV32 WLAN->LAN1 admission, packet and revocation paths."""
import argparse, hashlib, io, json, struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from stock_mailbox_diff import FirmwarePair, COMMAND
from native_pairs_diff import Native, SMAC, DMAC

def run(pair):
    checks=[]; packets=0; controls=0
    for selector in (0,1):
        t=Native(pair)
        assert t.command()==(0,15)
        # ABI1 and illegal wired endpoints remain outside admission.
        for abi,src,dst,sw,dw,bss in [(1,selector,2,2,24,0),(2,2,0,24,3,0),
                (2,selector,2,2,23,0),(2,selector,2,2,25,0),(2,selector,3,2,24,0),
                (2,selector,2,2,24,1),(2,selector,2,2,256,0)]:
            raw=bytearray(72)
            struct.pack_into('<4I',raw,0,0x10,34,0x43545031,abi|1<<16)
            struct.pack_into('<IIQIIHHBBBB',raw,16,0,1,1,1,1,sw,dw,src,dst,0,bss)
            raw[48:54]=SMAC;raw[54:60]=DMAC
            status,caps=t.command(raw=raw)
            assert status==-22 and caps==(0 if abi==1 else 15)
        assert t.command(1,src=selector,dst=2,swcid=2,dwcid=24)==(0,15)
        t.drain_quarantine()
        for family in (4,6):
            for tcp in (False,True):
                for ds in range(256):
                    p=t.take(selector=selector,wcid=2,family=family,tcp=tcp,ds=ds)
                    start=p['source']+p['header']+2
                    frame=bytearray(t.r.cpu.mem_read(start,p['length']-p['header']-2))
                    l4=54 if family==6 else 34
                    struct.pack_into('!HH',frame,l4,10000+ds,20000+ds)
                    if family==4:frame[26:34]=bytes((192,0,2,ds,198,51,100,255-ds))
                    else:frame[22:54]=bytes((ds,))*32
                    t.r.cpu.mem_write(start,bytes(frame))
                    assert t.submit(p)==(1,0x7f4087ff)
                    assert bytes(t.r.cpu.mem_read(start,len(frame)))==bytes(frame)
                    if len(frame)<72:assert bytes(t.r.cpu.mem_read(start+len(frame),72-len(frame)))==bytes(72-len(frame))
                    t.complete(p);packets+=1
        checks.append(f'WLAN selector {selector}: IPv4/IPv6 TCP/UDP, all 256 DS/ECN, changing IPs/ports, exact bytes and zero padding')
        # One packet owns the real TDMA reference. Wired revoke must wait for
        # both completion detach and final FIFO pop, then retire its epoch.
        p=t.take(selector=selector,wcid=2);assert t.submit(p)[0]==1
        assert t.command(4,src=2,swcid=24,sepoch=1)==(-11,15)
        stale=t.take(selector=selector,wcid=2);assert t.submit(stale)[0]==0;t.release(stale)
        assert t.command(1,token=2,src=selector,dst=2,swcid=2,dwcid=24)==(-11,15)
        t.complete(p,lock_retry=True)
        assert t.command(4,src=2,swcid=24,sepoch=1)==(-11,15)
        assert t.r.call(pair.symbols['npu_wifi_rx_tdma_complete'])==1
        assert t.command(4,src=2,swcid=24,sepoch=1)==(0,15)
        assert t.command(1,token=2,src=selector,dst=2,swcid=2,dwcid=24)==(-116,15)
        assert t.command(1,token=2,src=selector,dst=2,swcid=2,dwcid=24,depoch=2)==(0,15)
        t.drain_quarantine()
        old=t.take(selector=selector,wcid=2)
        assert t.command(3)==(0,15)
        assert t.command(1,token=3,src=selector,dst=2,swcid=2,dwcid=24,depoch=2,generation=2)==(0,15)
        t.drain_quarantine();assert t.submit(old)[0]==0;t.release(old)
        new=t.take(selector=selector,wcid=2);assert t.submit(new)[0]==1;t.complete(new)
        checks.append(f'WLAN selector {selector}: wired revoke waits actual TDMA completion, rejects old epoch, policy generation flush rejects old caller buffer')
        for args in (dict(src=2,swcid=23),dict(src=2,swcid=25),dict(src=3,swcid=24),dict(src=2,swcid=24,sepoch=0)):
            assert t.command(4,**args)==(-22,15)
        controls+=t.counter
    # Wired admission needs only the source WLAN receive ring. It neither
    # indexes quarantine[2] nor consults a fictitious third WLAN ring.
    t=Native(pair);assert t.command()==(0,15)
    ring_size=4+768*2
    t.r.word(pair.symbols['wifi_rx_rings'],0)
    assert t.command(1,src=1,dst=2,swcid=2,dwcid=24)==(0,15)
    assert t.command(1,slot=1,token=2,src=1,dst=0,swcid=2,dwcid=3)==(-11,15)
    t.r.word(pair.symbols['wifi_rx_rings']+ring_size,0)
    assert t.command(1,slot=1,token=2,src=1,dst=2,swcid=2,dwcid=24)==(-11,15)
    checks.append('wired destination uses a distinct endpoint and only the actual source WLAN ring')
    controls+=t.counter
    return dict(passed=True,packet_cases=packets,mailbox_commands=controls,checks=checks)

def main():
    p=argparse.ArgumentParser()
    for n in ('firmware','data','elf','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();elf=a.elf.read_bytes()
    pair=FirmwarePair(a.firmware.read_bytes(),a.data.read_bytes(),ELFFile(io.BytesIO(elf)))
    result=run(pair);result['elf_sha256']=hashlib.sha256(elf).hexdigest()
    a.output.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))
if __name__=='__main__':main()
