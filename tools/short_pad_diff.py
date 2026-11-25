"""Exercise actual RV32 short-padding bytes, publication and buffer ownership."""
import argparse
import hashlib
import io
import itertools
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.riscv_const import UC_RISCV_REG_A1, UC_RISCV_REG_A2
from stock_mailbox_diff import FirmwarePair, CODE, COMMAND, FIXTURE, HOST_RX_SOURCE, TDMA, TDMA_DONE, SRAM


def frame(family, size, ds=0):
    p = bytearray(size)
    p[:12] = bytes.fromhex('76cd3db148a3328024771436')
    struct.pack_into('!H', p, 12, 0x800 if family == 4 else 0x86dd)
    p[14] = 0x45 if family == 4 else 0x60 | ds >> 4
    p[15] = ds if family == 4 else ds << 4 & 255
    struct.pack_into('!H', p, 16 if family == 4 else 18, size - (14 if family == 4 else 54))
    for i in range(34 if family == 4 else 54, size):
        p[i] = (i * 7) & 255
    return bytes(p)


class PadPair(FirmwarePair):
    """Stock hook is an explicit contract oracle: zero tail, TDMA length=72.

    All routing, BA transitions and completion functions remain original RV32.
    The rebuilt path runs its full compiled RV32 implementation, without hooks.
    """
    def make(self, *args, **kwargs):
        stock, rebuilt = super().make(*args, **kwargs)
        self.last = (stock, rebuilt)
        self.writes = ([], [])
        def record(cpu, access, address, size, value, log):
            log.append((address, size, value))
        for trace, log in zip(self.last, self.writes):
            trace.cpu.hook_add(UC_HOOK_MEM_WRITE, record, log, begin=0x52a00000, end=0x52ffffff)
        def oracle(cpu, address, size, _):
            if address == CODE + 0xa8b8:
                length = cpu.reg_read(UC_RISCV_REG_A1)
                ethernet = cpu.reg_read(UC_RISCV_REG_A2)
                if length < 72:
                    for offset in range(length, 72):
                        cpu.mem_write(ethernet + offset, b'\0')
                        self.writes[0].append((ethernet + offset, 1, 0))
                    cpu.reg_write(UC_RISCV_REG_A1, 72)
        stock.cpu.hook_add(UC_HOOK_CODE, oracle, begin=CODE + 0xa8b8, end=CODE + 0xa8b8)
        return stock, rebuilt

    def verify(self):
        assert self.writes[0] == self.writes[1], self.writes
        return len(self.writes[1])

    def lifecycle(self, selector, header, frame_length, behavior):
        stock, r, bases = self.wifi_rx_rings(2, (1, 0), (768, 768), True)
        ring = self.wifi_rx_tdma_prepare(stock, r)
        old_id = 0 if selector else 768
        source = COMMAND | ((HOST_RX_SOURCE + old_id * 2048) & 0x3fffffff)
        length = header + 2 + frame_length
        slot = ring + selector * 32768
        csr = TDMA + selector * 16
        work = int.from_bytes(stock.cpu.mem_read(0x3e900000 + (0x2f3c if selector else 0x2dec),4), 'little')
        r.cpu.mem_map(source & ~4095,4096)
        content = bytearray(b'\xa5' * 2048)
        struct.pack_into('<H',content,0,length)
        content[13] = 0x24 if selector else 0x23
        r.cpu.mem_write(source,bytes(content))
        r.word(bases[selector]+4, 0xc0000000 | length << 16)
        r.word(csr+12, 11)
        assert r.call(self.symbols['npu_wifi_rx_take_single'], selector, FIXTURE) == 1
        self.writes[1].clear()
        publication = []
        def order(cpu, access, address, size, value, _):
            publication.append((address,size,value))
        for start,end in ((source,source+2047),(slot,slot+31),(csr+8,csr+11)):
            r.cpu.hook_add(UC_HOOK_MEM_WRITE,order,begin=start,end=end)
        submit = self.symbols['wifi_rx_tdma_submit']
        def call():
            return r.call(submit, selector,FIXTURE,header,0,0,72)
        original = bytes(r.cpu.mem_read(FIXTURE,8))
        for bad in (struct.pack('<IHH',source+1,old_id,length),
                    struct.pack('<IHH',source|0x80000000,old_id,length),
                    struct.pack('<IHH',source,old_id,0),
                    struct.pack('<IHH',source,old_id,1),
                    struct.pack('<IHH',source,old_id,header+2),
                    struct.pack('<IHH',source,old_id,1661),
                    struct.pack('<IHH',source,3000,length)):
            r.cpu.mem_write(FIXTURE,bad)
            assert call()==0xffffffff and not self.writes[1]
        r.cpu.mem_write(FIXTURE,original)
        for bad_header in (0xffffffff,0xfffffffe,1660):
            assert r.call(submit,selector,FIXTURE,bad_header,0,0,72)==0xffffffff
            assert not self.writes[1]
        if behavior == 'ring_full':
            r.word(csr+12,10)
            assert call()==3 and not self.writes[1]
            r.word(csr+12,11)
        if behavior == 'desc_busy':
            r.word(slot+4,0)
            assert call()==3 and not self.writes[1]
            r.word(slot+4,0x80000000)
        if behavior == 'lock_retry':
            r.blocked_semaphores.add(28)
            assert call()==0xfffffffe and not self.writes[1]
            r.blocked_semaphores.clear()
        publication.clear()
        assert call()==1
        assert int.from_bytes(r.cpu.mem_read(slot+4,4),'little')==72
        expected = content[:]
        expected[length:header+74] = bytes(72-frame_length)
        assert bytes(r.cpu.mem_read(source,2048))==bytes(expected)
        expected_writes=[(source+i,1,0) for i in range(length,header+74)]
        assert self.writes[1]==expected_writes
        assert publication[:len(expected_writes)] == expected_writes
        bank_write = [(slot+20, 4, 0x7f8087ff if r.cpu.tdma_bank_profile == 1 else 0x7f4087ff)] if r.cpu.tdma_bank_profile else []
        assert publication[len(expected_writes):] == bank_write + [
            (slot+16,4,0x80000000 | old_id<<14),
            (slot+8,4,0x80000000 | ((source+header+2)&0x3fffffff)),
            (slot+4,4,72),(csr+8,4,1)]
        r.word(csr+12,12)
        assert call()==0xffffffff and self.writes[1]==expected_writes
        assert r.call(self.symbols['npu_wifi_rx_return'],old_id)==0xffffffff
        if behavior == 'host_full':
            r.cpu.mem_write(work+10,b'\x03')
        complete=self.symbols['npu_wifi_rx_tdma_complete']
        r.word(TDMA_DONE-4,0x171234)
        r.word(TDMA_DONE,old_id | (0x10000 if behavior=='release' else 0))
        r.word(TDMA_DONE+4,1)
        if behavior == 'completion_retry':
            r.blocked_semaphores.add(28)
            assert r.call(complete)==0xfffffffe
            r.blocked_semaphores.clear()
        assert r.call(complete)==(2 if behavior=='host_full' else 1)
        if behavior not in ('release','host_full'):
            assert int.from_bytes(r.cpu.mem_read(work+6,2),'little')==length
            assert int.from_bytes(r.cpu.mem_read(work+8,2),'little')==length
        # Repeat completion cannot enqueue/free the same token again.
        before=bytes(r.cpu.mem_read(work,16)),bytes(r.cpu.mem_read(SRAM,6000))
        r.word(TDMA_DONE,old_id|0x10000)
        assert r.call(complete)==2
        assert before==(bytes(r.cpu.mem_read(work,16)),bytes(r.cpu.mem_read(SRAM,6000)))
        assert bytes(r.cpu.mem_read(source,2048))==bytes(expected)


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--firmware',type=Path,required=True)
    p.add_argument('--data',type=Path,required=True)
    p.add_argument('--elf',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    elf=a.elf.read_bytes()
    pair=PadPair(a.firmware.read_bytes(),a.data.read_bytes(),ELFFile(io.BytesIO(elf)))
    route_count=0
    for selector,groups,(family,length) in itertools.product(range(2),range(16),((4,34),(4,42),(4,54),(4,60),(4,71),(4,72),(6,54),(6,62),(6,71),(6,72))):
        packet=frame(family,length)
        pair.wifi_rx_route(selector,'tdma',groups,ethernet=packet,minimum_frame=72)
        assert pair.verify()==max(0,72-length)
        r=pair.last[1]
        source=COMMAND|((HOST_RX_SOURCE+(0 if selector else 768)*2048)&0x3fffffff)
        header=40+sum(size for index,size in enumerate((16,8,8,72)) if groups&1<<index)
        assert bytes(r.cpu.mem_read(source+header+2,length))==packet
        assert int.from_bytes(r.cpu.mem_read(source,2),'little')==header+2+length
        route_count+=1
    steps=(100,('amsdu',103,3),('amsdu',103,2),('amsdu',103,1),101,102,105,('bar',105),107,('scan',11))
    ba_count=0
    for selector,(family,length) in itertools.product(range(2),((4,42),(4,54),(4,71),(6,62),(6,71))):
        pair.wifi_rx_ba(selector,(8,99),steps,bridge=True,ethernet=frame(family,length))
        assert pair.verify()>0
        ba_count+=1
    lifecycle_count=0
    for selector,header,length,behavior in itertools.product(range(2),(40,144,255,1586),(34,54,71),('release','unbound','host_full','ring_full','desc_busy','lock_retry','completion_retry')):
        pair.lifecycle(selector,header,length,behavior)
        lifecycle_count+=1
    result={'passed':True,'elf_sha256':hashlib.sha256(elf).hexdigest(),'code_sha256':hashlib.sha256(ELFFile(io.BytesIO(elf)).get_section_by_name('.text').data()).hexdigest(),'route_cases':route_count,'ba_sequences':ba_count,'lifecycle_cases':lifecycle_count,'checks':['zero padding only after ownership and free descriptor','original packet bytes and RXD length unchanged','72-byte TDMA length','unbound host original length','retry does not modify packet','single completion/release','BA A-MSDU BAR timeout exact stock states']}
    a.output.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result))

if __name__=='__main__':
    main()
