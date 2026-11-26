import argparse
import hashlib
import itertools
import json
import struct
from io import BytesIO
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_RISCV, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MODE_RISCV32, __version__
from unicorn.riscv_const import (
    UC_RISCV_REG_A0, UC_RISCV_REG_A1, UC_RISCV_REG_A2, UC_RISCV_REG_A3, UC_RISCV_REG_A4,
    UC_RISCV_REG_A5, UC_RISCV_REG_A6, UC_RISCV_REG_A7, UC_RISCV_REG_GP,
    UC_RISCV_REG_PC, UC_RISCV_REG_RA, UC_RISCV_REG_SP, UC_RISCV_REG_X0,
)

from evidence import STOCK_DIGESTS
from tunnel_diff import (tunnel_cases, tunnel_ipv4_following_cases, tunnel_ipv6_following_cases,
                         tunnel_reassembly_cases, tunnel_segment_cases)

CODE = 0x84000000
GLOBAL = 0x3E900000
STOCK_GP = GLOBAL + 0x1328
COMMAND = 0x40000000
SRAM = 0x3E800000
SRAM_SIZE = 0x78000
CHIP = 0x1FB00000
PCIE_MAPPERS = (0x1FC08000, 0x1FC28000)
PCIE_RX_CSR = (0x20100540, 0x24100540)
MAILBOX = 0x1EC0C000
SEMAPHORE = 0x1EC03000
TIMER = 0x1EC10000
CLOCK = 0x1FA201FC
PLIC_PRIORITY = 0x0C000000
PLIC_ENABLE = 0x0C002000
PLIC_DISABLE = 0x0C003000
PLIC_CLAIM = 0x0C200004
HOST_RX = 0x1EC0D000
HOST_RX_RING_BASES = (0x93000000, 0x93003000)
HOST_RX_RING_BYTES = 512 * 24
HOST_RX_DMA = 0x1FB30000
HOST_RX_SOURCE = 0x92A00000
HOST_RX_DESTINATION = 0x93006000
TDMA = 0x1FB50800
TDMA_DONE = TDMA + 0x7E0
TDMA_RINGS_BYTES = 0x10000
FIXTURE = 0x10000000
STOP = FIXTURE + 0x100
CALLBACK = FIXTURE + 0x200
STACK = FIXTURE + 0x1000
STOCK_WIFI_FIELDS = ((GLOBAL + 0xB38, 1), (GLOBAL + 0x366C, 4), (GLOBAL + 0x2F20, 1),
                     (GLOBAL + 0x35A8, 1), (GLOBAL + 0x3638, 4), (GLOBAL + 0x35A9, 1),
                     (GLOBAL + 0x2F38, 4), (GLOBAL + 0x2F34, 4))
WIFI_SET_CASES = {
    (0x10, 0): (0x20100540, 0x20000000),
    (0x11, 0): (0x24100540, 0x27FFFFF0),
    (0x1F, 0): (0x24100540,),
    **{case: (0, 1, 2, 0x80, 0xFF, 0x98765400, 0x1234ABCD, 0xFFFFFFFF)
       for case in ((0x11, 5), (0x11, 7), (0x10, 8), (0x10, 12), (0x10, 14),
                    (0x11, 18), (0xF123A51F, 18))},
}


# The dedicated TDMA test checks FPORT choice, write order and failure paths.
# In the stock comparison, normalize only the enabled rebuilt profile's MSG1
# store at +20 of its actual TDMA ring. Every other side effect stays exact.
def checked_bank_message(cpu, address, size, value):
    profile = getattr(cpu, 'tdma_bank_profile', 0)
    if not profile or size != 4:
        return False
    expected = (0x7f8087ff,) if profile == 1 else (0x7f4087ff, 0x7f8087ff)
    if value not in expected:
        return False
    ring = int.from_bytes(cpu.mem_read(cpu.tdma_bank_pointer, 4), 'little')
    return bool(ring and ring <= address < ring + TDMA_RINGS_BYTES and
                (address - ring) % 32 == 20)


class Trace:
    def __init__(self, stock, hart, slot_status, stuck_ack, ack_on):
        self.stock = stock
        self.hart = hart
        self.slot = 0x30 + 16 * hart
        self.registers = {self.slot: 0x80000000, self.slot + 4: 0xCAFE0018,
                          self.slot + 12: slot_status, 0xB8: 0xFFFFFFFF}
        self.stuck_ack = stuck_ack
        self.ack_on = ack_on
        self.outbound_reads = 0
        self.mmio = []
        self.callbacks = []
        self.callback_return = 0x560D
        self.rx_handoffs = None
        self.rx_classifier_result = 0xFFFFFFFF
        self.semaphore_granted = True
        self.blocked_semaphores = set()
        self.semaphore_indices = (30,)
        self.cpu = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
        for address, size in ((CODE, 0x38000), (GLOBAL, 0x8000),
                              (COMMAND, 0x2000), (FIXTURE, 0x1000), (PLIC_PRIORITY, 0x1000)):
            self.cpu.mem_map(address, size)
        self.cpu.mmio_map(MAILBOX, 0x1000, self.read, None, self.write, None)
        self.cpu.mmio_map(SEMAPHORE, 0x1000, self.read_semaphore, None, self.write_semaphore, None)
        self.word(CALLBACK, 0x00008067)
        self.cpu.hook_add(UC_HOOK_CODE, self.hook)

    def read(self, cpu, offset, size, _):
        assert size == 4
        if offset == 0xBC:
            self.outbound_reads += 1
            if self.outbound_reads == self.ack_on:
                self.registers[offset] |= 0x16
        value = self.registers.get(offset, 0)
        self.mmio.append(('read', offset, value))
        return value

    def write(self, cpu, offset, size, value, _):
        assert size == 4
        self.mmio.append(('write', offset, value))
        self.registers[offset] = value if offset != 0 else value & self.stuck_ack

    def read_semaphore(self, cpu, offset, size, _):
        index = (offset - (self.hart & 3) * 0x400) // 4
        assert size == 4 and offset % 4 == 0 and index in self.semaphore_indices, (offset, index)
        granted = self.semaphore_granted and index not in self.blocked_semaphores
        value = 0x10000 | (self.hart << 8) if granted else 0
        self.mmio.append(('read', SEMAPHORE + offset, value))
        return value

    def write_semaphore(self, cpu, offset, size, value, _):
        assert size == 4
        self.mmio.append(('write', SEMAPHORE + offset, value))

    def hook(self, cpu, address, size, _):
        if size == 4:
            opcode = int.from_bytes(cpu.mem_read(address, size), 'little')
            if opcode & 0xFFFFF07F == 0xF1402073:
                destination = (opcode >> 7) & 31
                if destination:
                    cpu.reg_write(UC_RISCV_REG_X0 + destination, self.hart)
                cpu.reg_write(UC_RISCV_REG_PC, address + size)
                return
        if address == CALLBACK:
            self.callbacks.append((cpu.reg_read(UC_RISCV_REG_A0), cpu.reg_read(UC_RISCV_REG_A1)))
            cpu.reg_write(UC_RISCV_REG_A0, self.callback_return)
            return
        elif self.stock and address in (CODE + 0x3664, CODE + 0x2F56):
            cpu.reg_write(UC_RISCV_REG_A0, 0)
        elif self.stock and address == CODE + 0x6BF2 and self.rx_handoffs is not None:
            self.rx_handoffs.append(tuple(cpu.reg_read(register) for register in
                                          (UC_RISCV_REG_A0, UC_RISCV_REG_A1, UC_RISCV_REG_A2)))
            cpu.reg_write(UC_RISCV_REG_A0, self.rx_classifier_result)
        else:
            return
        cpu.reg_write(UC_RISCV_REG_PC, cpu.reg_read(UC_RISCV_REG_RA))

    def word(self, address, value):
        self.cpu.mem_write(address, struct.pack('<I', value))

    def call(self, address, *arguments, step_limit=3500, stack_words=()):
        stack_pointer = STACK - (16 if stack_words else 0)
        if stack_words:
            self.cpu.mem_write(stack_pointer, struct.pack(f'<{len(stack_words)}I', *stack_words))
        self.cpu.reg_write(UC_RISCV_REG_SP, stack_pointer)
        self.cpu.reg_write(UC_RISCV_REG_RA, STOP)
        for reg, value in zip((UC_RISCV_REG_A0, UC_RISCV_REG_A1, UC_RISCV_REG_A2, UC_RISCV_REG_A3,
                               UC_RISCV_REG_A4, UC_RISCV_REG_A5, UC_RISCV_REG_A6, UC_RISCV_REG_A7), arguments):
            self.cpu.reg_write(reg, value)
        self.cpu.emu_start(address, STOP, count=step_limit)
        if self.cpu.reg_read(UC_RISCV_REG_PC) != STOP:
            raise RuntimeError(f'Function {address:#x} did not return')
        return self.cpu.reg_read(UC_RISCV_REG_A0)


class FirmwarePair:
    def __init__(self, stock, stock_data, elf):
        self.stock = stock
        self.stock_data = stock_data
        self.segments = [(segment['p_vaddr'], segment.data()) for segment in elf.iter_segments()
                         if segment['p_type'] == 'PT_LOAD' and segment['p_filesz']]
        self.symbols = {symbol.name: symbol['st_value']
                        for symbol in elf.get_section_by_name('.symtab').iter_symbols()}

    def make(self, hart=0, status=0, stuck_ack=0, ack_on=1):
        stock = Trace(True, hart, status, stuck_ack, ack_on)
        stock.cpu.mem_write(CODE, self.stock)
        stock.cpu.reg_write(UC_RISCV_REG_GP, STOCK_GP)
        stock.word(GLOBAL + 0x37AC, 30)
        rebuilt = Trace(False, hart, status, stuck_ack, ack_on)
        for address, data in self.segments:
            rebuilt.cpu.mem_write(address, data)
        profile = self.symbols.get('npu_ct_tdma_bank_profile')
        rebuilt.cpu.tdma_bank_profile = int.from_bytes(rebuilt.cpu.mem_read(profile, 4), 'little') if profile else 0
        assert rebuilt.cpu.tdma_bank_profile in (0, 1, 2)
        rebuilt.cpu.tdma_bank_pointer = self.symbols['wifi_rx_tdma_base']
        return stock, rebuilt

    def slot(self, hart, source, status, installed, stuck_ack=0, parameter=0x80000000):
        stock, rebuilt = self.make(hart, status, stuck_ack)
        for trace in (stock, rebuilt):
            trace.registers[trace.slot] = parameter
        command = (status >> 11) & 15
        if installed:
            stock.word(STOCK_GP - 0x758 + 4 * (20 * hart + 12 + command), CALLBACK)
            assert rebuilt.call(self.symbols['npu_mbox_register_slot'], hart, command, CALLBACK) == 0
        stock.call(CODE + 0x2A3C, source)
        rebuilt.call(self.symbols['npu_mailbox_interrupt'], source)
        assert stock.mmio == rebuilt.mmio, (hart, source, hex(status), stock.mmio, rebuilt.mmio)
        assert stock.callbacks == rebuilt.callbacks, (stock.callbacks, rebuilt.callbacks)
        assert all(arguments[0] == parameter for arguments in rebuilt.callbacks)
        if source == hart + 8:
            assert stock.mmio and stock.mmio[0] == ('write', 0, 1 << hart)
            assert bool(stock.callbacks) == (installed and not stuck_ack and not status & 0x20)
        else:
            assert not stock.mmio

    def registered_buffer(self, hart, command, synchronous):
        stock, rebuilt = self.make(hart, (command << 11) | 0x20 | synchronous)
        stock.word(STOCK_GP - 0x758 + 4 * (20 * hart + 12 + command), CALLBACK)
        assert rebuilt.call(self.symbols['npu_mbox_register_slot'], hart, command, CALLBACK) == 0
        for address, size in ((0x82345000, 0xabcda055), (0x34567000, 0x10001),
                              (0, 8), (0x82345000, 0x10000)):
            outputs = []
            for trace, irq, get in ((stock, CODE + 0x2a3c, CODE + 0x2be2),
                                    (rebuilt, self.symbols['npu_mailbox_interrupt'],
                                     self.symbols['npu_mbox_registered_buffer'])):
                trace.registers[trace.slot] = address
                trace.registers[trace.slot + 4] = size
                trace.call(irq, hart + 8)
                trace.cpu.mem_write(FIXTURE, b'\xa5' * 8)
                result = trace.call(get, hart, command, FIXTURE, FIXTURE + 4)
                outputs.append((result, bytes(trace.cpu.mem_read(FIXTURE, 8))))
            expected = ((0, struct.pack('<IH', address, size & 0xffff) + b'\xa5\xa5')
                        if address and size & 0xffff else (0xffffffff, b'\xa5' * 8))
            assert outputs == [expected, expected] and stock.mmio == rebuilt.mmio
            assert not stock.callbacks and not rebuilt.callbacks

    def shared(self, function_type, function_id, installed=False):
        stock, rebuilt = self.make()
        for trace in (stock, rebuilt):
            trace.word(COMMAND, (function_type << 4) | 3)
            trace.word(COMMAND + 4, function_id)
        if installed:
            stock_table = {1: 0x108, 2: 0x37E4, 3: 0xDC, 4: 0x37E0}[function_type]
            stock.word(GLOBAL + stock_table + 4 * function_id, CALLBACK)
            assert rebuilt.call(self.symbols['npu_mbox_register'], function_type, function_id, CALLBACK) == 0
        stock_result = stock.call(CODE + 0x2804, 0x80000000)
        rebuilt_result = rebuilt.call(self.symbols['npu_mbox_dispatch_shared'], 0x80000000, 8, 0)
        assert stock_result == rebuilt_result, (function_type, function_id, stock_result, rebuilt_result)
        assert [values[0] for values in stock.callbacks] == [values[1] for values in rebuilt.callbacks]

    def shared_interrupt(self, synchronous, parameter=0x80000000):
        stock, rebuilt = self.make(status=int(synchronous))
        alias = COMMAND | (parameter & (COMMAND - 1))
        for trace in (stock, rebuilt):
            if alias & ~0xfff != COMMAND:
                trace.cpu.mem_map(alias & ~0xfff, 0x1000)
            trace.word(alias, 0x11)
            trace.word(alias + 4, 3)
            trace.registers[trace.slot] = parameter
        stock.word(STOCK_GP - 0x728, CODE + 0x2804)
        stock.word(GLOBAL + 0x108 + 3 * 4, CALLBACK)
        rebuilt.call(self.symbols['npu_mailbox_init'])
        rebuilt.mmio.clear()
        assert rebuilt.call(self.symbols['npu_mbox_register'], 1, 3, CALLBACK) == 0
        stock.call(CODE + 0x2A3C, 8)
        rebuilt.call(self.symbols['npu_mailbox_interrupt'], 8)
        assert stock.mmio == rebuilt.mmio, (stock.mmio, rebuilt.mmio)
        assert len(stock.callbacks) == len(rebuilt.callbacks) == 1
        assert stock.callbacks[0][0] == rebuilt.callbacks[0][1] == alias

    def notify(self, hart, ack_on, semaphore_granted=True):
        stock, rebuilt = self.make(hart=hart, ack_on=ack_on)
        stock.semaphore_granted = rebuilt.semaphore_granted = semaphore_granted
        stock.cpu.mem_write(FIXTURE, struct.pack('<IIH', 0x12, 0x23, 0xBEEF))
        stock_result = stock.call(CODE + 0x298E, FIXTURE)
        rebuilt_result = rebuilt.call(self.symbols['npu_notify_host'], 0x12, 0x23, 0xBEEF)
        assert stock_result == rebuilt_result and stock.mmio == rebuilt.mmio, (ack_on, stock.mmio, rebuilt.mmio)

    def timer_irq(self, clock, initial_control):
        stock, rebuilt = self.make()
        stock.cpu.mem_write(GLOBAL, self.stock_data)
        stock.word(GLOBAL + 0x37B4, 0)
        writes = ([], [])

        def record(cpu, access, address, size, value, log):
            if not checked_bank_message(cpu, address, size, value):
                log.append((address, size, value))

        mask = 1 << 19
        for trace, log in zip((stock, rebuilt), writes):
            for address in (TIMER, CLOCK & ~0xFFF, PLIC_ENABLE, PLIC_DISABLE, PLIC_CLAIM & ~0xFFF):
                trace.cpu.mem_map(address, 0x1000)
            trace.word(CLOCK, clock)
            trace.word(TIMER + 0x100, initial_control)
            trace.word(PLIC_ENABLE, 0x20)
            trace.word(PLIC_DISABLE, 0xFFFFFFFF)
            for address in (TIMER + 0x100, TIMER + 0x104, PLIC_ENABLE, PLIC_DISABLE, PLIC_CLAIM):
                trace.cpu.hook_add(UC_HOOK_MEM_WRITE, record, log, begin=address, end=address + 3)

        stock.call(CODE + 0x2530, 0, 1, 10)
        rebuilt.call(self.symbols['npu_timer_init'])
        rebuilt.call(self.symbols['npu_plic_hart_init'], 0)
        assert rebuilt.cpu.mem_read(PLIC_ENABLE, 4) == struct.pack('<I', 0x20 | 1 << 9 | 1 << 23)
        for trace in (stock, rebuilt):
            trace.hart = 2
            trace.word(PLIC_ENABLE, 0x20)
            trace.word(PLIC_DISABLE, 0xFFFFFFFF)
        stock.call(CODE + 0x2154, step_limit=20000)
        assert stock.cpu.mem_read(PLIC_ENABLE, 4) == bytes(4)
        stock.word(PLIC_ENABLE, 0x20)
        stock.call(CODE + 0x20C6, 18, CODE + 0x23C2, 4)
        rebuilt.call(self.symbols['npu_plic_hart_init'], 2)
        assert stock.cpu.mem_read(PLIC_ENABLE, 4) == struct.pack('<I', 0x20 | mask)
        assert rebuilt.cpu.mem_read(PLIC_ENABLE, 4) == struct.pack('<I', 0x20 | mask | 1 << 11)
        assert rebuilt.cpu.mem_read(PLIC_DISABLE, 4) == struct.pack('<I', 0xFFFFFFFF & ~(mask | 1 << 11))
        assert stock.cpu.mem_read(PLIC_PRIORITY + 19 * 4, 4) == rebuilt.cpu.mem_read(
            PLIC_PRIORITY + 19 * 4, 4) == struct.pack('<I', 16)
        assert [event for event in writes[0] if TIMER <= event[0] < TIMER + 0x1000] == [
            event for event in writes[1] if TIMER <= event[0] < TIMER + 0x1000], (clock, writes)

        for tick in (1, 2, 3):
            for trace, log in zip((stock, rebuilt), writes):
                trace.word(PLIC_CLAIM, 19)
                log.clear()
            assert stock.call(CODE + 0x2F7C, 0x8000000B, FIXTURE, 0, 0) == FIXTURE
            assert rebuilt.call(self.symbols['npu_trap_dispatch'], 0x8000000B, FIXTURE, 0, 0) == FIXTURE
            assert writes[0] == writes[1] == [(TIMER + 0x100, 4, ((initial_control | 1) & 0x02000027) | 1 << 16),
                                              (PLIC_CLAIM, 4, 19)], (clock, tick, writes)
            assert stock.cpu.mem_read(GLOBAL + 0x2A38, 4) == rebuilt.cpu.mem_read(
                self.symbols['wifi_rx_ba_now'], 4) == struct.pack('<I', tick)

    def last_hart_mailbox(self):
        stock, rebuilt = self.make(hart=7, status=1)
        claim = 16
        for trace in (stock, rebuilt):
            for address in (PLIC_ENABLE, PLIC_DISABLE, PLIC_CLAIM & ~0xfff):
                trace.cpu.mem_map(address, 0x1000)
            trace.word(PLIC_ENABLE, 0x23)
            trace.word(PLIC_DISABLE, 0xffffffef)
        stock.cpu.reg_write(UC_RISCV_REG_SP, STACK)
        stock.cpu.emu_start(CODE + 0x232, CODE + 0x266, count=200)
        assert stock.cpu.reg_read(UC_RISCV_REG_PC) == CODE + 0x266
        rebuilt.call(self.symbols['npu_stock_hart_init'], 7)
        for address, value in ((PLIC_ENABLE, 0x23 | (1 << claim)),
                               (PLIC_DISABLE, 0xffffffef & ~(1 << claim))):
            for trace in (stock, rebuilt):
                assert trace.cpu.mem_read(address, 4) == struct.pack('<I', value)
        entry = GLOBAL + 0x2738 + 15 * 4
        stock_handler, = struct.unpack('<I', stock.cpu.mem_read(entry, 4))
        assert stock_handler == CODE + 0x2a3c
        stock.call(stock_handler, 15)
        rebuilt.word(PLIC_CLAIM, claim)
        completions = []
        rebuilt.cpu.hook_add(UC_HOOK_MEM_WRITE, lambda cpu, access, address, size, value, ctx:
                             completions.append((size, value)), begin=PLIC_CLAIM, end=PLIC_CLAIM + 3)
        assert rebuilt.call(self.symbols['npu_trap_dispatch'], 0x8000000b, FIXTURE, 0, 0) == FIXTURE
        assert completions == [(4, claim)] and stock.mmio == rebuilt.mmio
        assert rebuilt.mmio[-1] == ('write', rebuilt.slot + 12, 3)

    def uart_boot_sequence(self):
        stock, rebuilt = self.make()
        logs = ([], [])
        expected = [(TIMER + offset, 4, value) for offset, value in
                    ((8, 15), (0x10, 0), (0x24, 0), (4, 1), (0xc, 0x80),
                     (0x2c, 0xea00fde8), (0, 1), (4, 0), (0xc, 3))]

        def record(cpu, access, address, size, value, log):
            if not checked_bank_message(cpu, address, size, value):
                log.append((address, size, value))

        def skip_banner(cpu, address, size, context):
            cpu.reg_write(UC_RISCV_REG_PC, cpu.reg_read(UC_RISCV_REG_RA))

        stock.cpu.hook_add(UC_HOOK_CODE, skip_banner, begin=CODE + 0x3272, end=CODE + 0x3272)
        for trace, log in zip((stock, rebuilt), logs):
            trace.cpu.mem_map(TIMER, 0x1000)
            trace.cpu.mem_write(TIMER, b'\xa5' * 0x1000)
            trace.cpu.hook_add(UC_HOOK_MEM_WRITE, record, log, begin=TIMER, end=TIMER + 0xfff)
        stock.call(CODE + 0x353e)
        rebuilt.call(self.symbols['npu_uart_init'])
        assert logs[0] == logs[1] == expected
        assert stock.cpu.mem_read(TIMER, 0x30) == rebuilt.cpu.mem_read(TIMER, 0x30)
        assert rebuilt.cpu.mem_read(TIMER + 0x100, 8) == b'\xa5' * 8
        preserved_uart = rebuilt.cpu.mem_read(TIMER, 0x30)
        rebuilt.cpu.mem_map(CLOCK & ~0xfff, 0x1000)
        rebuilt.word(CLOCK, 7)
        logs[1].clear()
        rebuilt.call(self.symbols['npu_timer_init'])
        assert rebuilt.cpu.mem_read(TIMER, 0x30) == preserved_uart
        assert logs[1] == [(TIMER + 0x104, 4, 250000), (TIMER + 0x100, 4, 0xa5a5a5a5)]
        return 1

    def console_transmit(self):
        stock, rebuilt = self.make()
        base = 0x1fbf0000
        logs = ([], [])
        busy = [0, 0]

        def read(cpu, offset, size, index):
            assert offset == 0x14 and size == 4
            value = 0xffffffdf if busy[index] else 0xffffffff
            busy[index] = max(0, busy[index] - 1)
            logs[index].append(('read', base + offset, size, value))
            return value

        def write(cpu, offset, size, value, index):
            assert offset == 0 and size == 4 and 0 <= value <= 255
            logs[index].append(('write', base + offset, size, value))

        def wrong_read(cpu, offset, size, _):
            raise AssertionError(('internal UART console read', offset, size))

        def wrong_write(cpu, offset, size, value, _):
            raise AssertionError(('internal UART console write', offset, size, value))

        for index, trace in enumerate((stock, rebuilt)):
            trace.cpu.mmio_map(base, 0x1000, read, index, write, index)
            trace.cpu.mmio_map(TIMER, 0x1000, wrong_read, None, wrong_write, None)
        for value in range(256):
            for log in logs:
                log.clear()
            stock.call(CODE + 0x360c, value)
            assert rebuilt.call(self.symbols['npu_console_try_putc'], value) == 1
            assert logs[0] == logs[1] == [('read', base + 0x14, 4, 0xffffffff),
                                         ('write', base, 4, value)]
        for log in logs:
            log.clear()
        busy[:] = [3, 3]
        stock.call(CODE + 0x360c, 0x5a)
        for _ in range(3):
            assert rebuilt.call(self.symbols['npu_console_try_putc'], 0x5a) == 0
        assert rebuilt.call(self.symbols['npu_console_try_putc'], 0x5a) == 1
        assert logs[0] == logs[1]
        return 257

    def boot_smoke(self, revision, strap, configuration, tdma, hart7_payload=None):
        _, trace = self.make()
        trace.registers[0x194] = configuration
        trace.registers[0x140] = 0xFFFFFFFF
        trace.semaphore_indices = (18,)
        trace.cpu.mem_map(SRAM, SRAM_SIZE)
        trace.cpu.mem_map(TDMA & ~0xFFF, 0x3000)
        for address in (TIMER, CLOCK & ~0xFFF, PLIC_ENABLE, PLIC_DISABLE, PLIC_CLAIM & ~0xFFF,
                        0x1EC00000, 0x1EC11000, CHIP):
            trace.cpu.mem_map(address, 0x1000)
        trace.word(CHIP + 0x64, revision << 16)
        trace.word(CHIP + 0x284, strap)
        trace.word(CLOCK, 7)
        released = self.symbols['npu_secondary_release']
        bss_start, bss_end = (self.symbols[name] for name in ('__bss_start', '__bss_end'))
        assert released == GLOBAL and released + 4 <= bss_start < bss_end
        trace.cpu.mem_write(GLOBAL, b'\xa5' * 0x8000)
        trace.word(GLOBAL, 0)
        trace.cpu.reg_write(UC_RISCV_REG_PC, CODE)
        reset = trace.cpu.context_save()
        waiting = {}
        initialized = []
        primary = self.symbols['npu_stock_boot_init']
        entry = self.symbols['npu_payload_entry']

        def hart_init(cpu, address, size, context):
            assert cpu.mem_read(released, 4) == struct.pack('<I', 1), trace.hart
            initialized.append(trace.hart)

        hart_entry = self.symbols['npu_stock_hart_init']
        trace.cpu.hook_add(UC_HOOK_CODE, hart_init, begin=hart_entry, end=hart_entry)

        def run(hart, context, end, budget):
            trace.hart = hart
            trace.cpu.context_restore(context)
            trace.cpu.emu_start(trace.cpu.reg_read(UC_RISCV_REG_PC), end, count=budget)
            return trace.cpu.context_save()

        for hart in range(1, 8):
            waiting[hart] = run(hart, reset, entry, 100)
        assert not initialized and not trace.mmio
        primary_context = run(0, reset, primary, 100000)
        assert trace.cpu.reg_read(UC_RISCV_REG_PC) == primary
        assert trace.cpu.mem_read(bss_start, bss_end - bss_start) == bytes(bss_end - bss_start)
        assert trace.cpu.mem_read(bss_end, 4) == b'\xa5' * 4
        assert trace.cpu.mem_read(released, 4) == bytes(4)
        for hart in waiting:
            waiting[hart] = run(hart, waiting[hart], entry, 100)
        assert not initialized and not trace.mmio
        release_context = run(0, primary_context, hart_entry, 1200000)
        assert trace.cpu.reg_read(UC_RISCV_REG_PC) == hart_entry
        assert trace.cpu.mem_read(released, 4) == struct.pack('<I', 1)
        for hart in (*waiting, 0):
            context = run(hart, waiting[hart] if hart else release_context, entry, 10000)
            if hart == 7 and hart7_payload is not None:
                hart7_context = context
            assert trace.cpu.reg_read(UC_RISCV_REG_PC) == entry
            assert trace.cpu.reg_read(UC_RISCV_REG_SP) == 0x8401C000 + hart * 0x4000
        assert initialized == [*waiting, 0]
        assert trace.registers[0x194] == configuration and trace.registers[0x140] == 0xFFFFFFFF
        assert trace.cpu.mem_read(released, 4) == struct.pack('<I', 1)
        assert trace.cpu.mem_read(TIMER + 0x104, 4) == struct.pack('<I', 250000)
        assert trace.cpu.mem_read(TIMER + 0x2c, 4) == struct.pack('<I', 0xea00fde8)
        assert trace.cpu.mem_read(TDMA + 0x204, 4) == struct.pack('<I', 0x71 if tdma else 0)
        if hart7_payload is not None:
            trace.hart = 7
            trace.cpu.context_restore(hart7_context)
            return hart7_payload(trace)

    def wifi_hwnat_init(self, synchronous):
        stock, rebuilt = self.make(status=int(synchronous))
        stock.cpu.mem_write(GLOBAL, self.stock_data)
        assert struct.unpack_from('<I', self.stock_data, 0x108 + 30 * 4)[0] == CODE + 0xa506
        stock.word(STOCK_GP - 0x728, CODE + 0x2804)
        rebuilt.call(self.symbols['npu_mailbox_init'])
        state = rebuilt.call(self.symbols['npu_wifi_state']) + 8 * 4
        stock_fields = [GLOBAL + 0xb40, *(GLOBAL + 0x26d0 + 4 * index for index in range(6)), GLOBAL + 0x37dc]
        rebuilt_fields = [state + 4 * index for index in range(8)]
        traces = (stock, rebuilt)
        records = ([], [])
        fields = (stock_fields, rebuilt_fields)

        def record(cpu, access, address, width, value, context):
            addresses, changes = context
            if address in addresses:
                assert width == 4
                changes.append((addresses.index(address), value))

        def values(trace, addresses):
            return [int.from_bytes(trace.cpu.mem_read(address, 4), 'little') for address in addresses]

        expected = [0xffffffff, *([0] * 7)]
        for trace, addresses, changes in zip(traces, fields, records):
            assert values(trace, addresses) == expected
            trace.cpu.hook_add(UC_HOOK_MEM_WRITE, record, (addresses, changes),
                               begin=min(addresses), end=max(addresses) + 3)
        parameters = (0xffffffff, 0, 0xfffffffe, 0xffffffff, 0x80000000)
        for index, parameter in enumerate(parameters):
            payload = [(0x95837efb * (index + pos + 1)) & 0xffffffff for pos in range(6)]
            message = struct.pack('<10I', (0x10, 0x11, 0x1f)[index % 3], 30, *payload, 0xdeadbeef, parameter)
            if index % 2:
                message = message.ljust(0x1250, b'\xa5')
            expected_writes = [(0, parameter)]
            if parameter != 0xffffffff:
                expected_writes += list(enumerate(payload, 1)) + [(7, 1)]
            for number, value in expected_writes:
                expected[number] = value
            for trace, addresses, changes, irq in zip(traces, fields, records,
                                                      (CODE + 0x2a3c, self.symbols['npu_mailbox_interrupt'])):
                trace.cpu.mem_write(COMMAND, message)
                trace.registers[trace.slot + 4] = len(message)
                trace.registers[trace.slot + 12] = int(synchronous)
                trace.outbound_reads = 0
                trace.mmio.clear()
                changes.clear()
                trace.call(irq, 8)
                assert changes == expected_writes and values(trace, addresses) == expected
                assert trace.cpu.mem_read(COMMAND, len(message)) == message
            assert stock.mmio == rebuilt.mmio

        for length in (8, 32, 36, 39):
            records[1].clear()
            assert rebuilt.call(self.symbols['npu_mbox_dispatch_shared'], 0x80000000, length, 0) == 0
            assert not records[1] and values(rebuilt, rebuilt_fields) == expected
        return len(parameters), 4

    def wifi_pcie_state(self, synchronous):
        stock, rebuilt = self.make(status=int(synchronous))
        stock.cpu.mem_write(GLOBAL, self.stock_data)
        assert struct.unpack_from('<I', self.stock_data, 0x108 + 13 * 4)[0] == CODE + 0xa31a
        stock.word(STOCK_GP - 0x728, CODE + 0x2804)
        rebuilt.call(self.symbols['npu_mailbox_init'])
        flags = (GLOBAL + 0x3650, rebuilt.call(self.symbols['npu_wifi_state']) + 64)
        expected = bytearray(b'\xa5\x5a')
        for trace, address in zip((stock, rebuilt), flags):
            trace.cpu.mem_write(address, bytes(expected))
        selectors = (2, 1, 1, 15, 0, *range(16))
        for index, selector in enumerate(selectors):
            message = struct.pack('<II', 0xa5200010 | selector, 13)
            if index % 2:
                message = message.ljust(0x1250, b'\xce')
            if selector < 2:
                expected[selector] = 1
            for trace, address, irq in zip((stock, rebuilt), flags,
                                            (CODE + 0x2a3c, self.symbols['npu_mailbox_interrupt'])):
                trace.cpu.mem_write(COMMAND, message)
                trace.registers[trace.slot + 4] = len(message)
                trace.registers[trace.slot + 12] = int(synchronous)
                trace.outbound_reads = 0
                trace.mmio.clear()
                trace.call(irq, 8)
                assert trace.cpu.mem_read(address, 2) == expected
                assert trace.cpu.mem_read(COMMAND, len(message)) == message
            assert stock.mmio == rebuilt.mmio
        return len(selectors)

    def wifi_last_rate_and_init(self, synchronous):
        stock, rebuilt = self.make(status=int(synchronous))
        stock.cpu.mem_write(GLOBAL, self.stock_data)
        stock.word(STOCK_GP - 0x728, CODE + 0x2804)
        assert struct.unpack_from('<I', self.stock_data, 0xdc + 4)[0] == CODE + 0x9fa4
        assert struct.unpack_from('<I', self.stock_data, 0x108 + 8)[0] == CODE + 0x9fa0
        rebuilt.call(self.symbols['npu_mailbox_init'])
        cases = guards = 0
        address = COMMAND + 4
        for header, function_id, minimum in ((0x30, 1, 16), (0x10, 2, 8)):
            for selector, length in itertools.product(range(16), (minimum, 0x1250)):
                body = struct.pack('<II', 0xdeadbe00 | header | selector, function_id)
                body += bytes([0xa0 | selector]) * (length - len(body))
                original = b'HEAD' + body + b'TAIL'
                expected = bytearray(original)
                if header == 0x30:
                    struct.pack_into('<II', expected, 12, 0xde, 0xd05)
                for trace, irq in ((stock, CODE + 0x2a3c), (rebuilt, self.symbols['npu_mailbox_interrupt'])):
                    trace.cpu.mem_write(COMMAND, original)
                    trace.registers[trace.slot] = address
                    trace.registers[trace.slot + 4] = length
                    trace.registers[trace.slot + 12] = int(synchronous)
                    trace.outbound_reads = 0
                    trace.mmio.clear()
                    trace.call(irq, 8)
                    assert trace.cpu.mem_read(COMMAND, len(original)) == expected
                assert stock.mmio == rebuilt.mmio
                cases += 1
            if not synchronous:
                continue
            original = b'HEAD' + struct.pack('<II', header, function_id) + b'unchanged outputs'
            for length in range(minimum):
                rebuilt.cpu.mem_write(COMMAND, original)
                assert rebuilt.call(self.symbols['npu_mbox_dispatch_shared'], address, length, 0) == 0
                assert rebuilt.cpu.mem_read(COMMAND, len(original)) == original
                guards += 1
        return cases, guards

    def wifi_empty_controls(self, synchronous):
        stock, rebuilt = self.make(status=int(synchronous))
        stock.cpu.mem_write(GLOBAL, self.stock_data)
        stock.word(STOCK_GP - 0x728, CODE + 0x2804)
        rebuilt.call(self.symbols['npu_mailbox_init'])
        queries = ((0, 12, 0xa396), (6, 12, 0xa18a), (7, 12, 0xa1c8), (8, 8, 0xa5a8))
        setters = tuple(zip(range(19, 29), (12, 12, 12, 12, 12, 24, 12, 10, 8, 12),
                            (0xa072, 0xa03c, 0x9fde, 0x9fc8, 0x9fb6,
                             0xa088, 0xa0a6, 0xa0d8, 0xa124, 0xa158)))
        cases = guards = 0
        state = self.symbols['wifi_state']
        preserved_state = bytes(range(68))
        rebuilt.cpu.mem_write(state, preserved_state)
        for header, controls, table in ((0x30, queries, 0xdc), (0x10, setters, 0x108)):
            for function_id, minimum, entry in controls:
                assert struct.unpack_from('<I', self.stock_data, table + function_id * 4)[0] == CODE + entry
                for selector, length in itertools.product(range(16), (minimum, 0x1250)):
                    message = struct.pack('<II', 0xcafe0000 | header | selector, function_id)
                    message += b'\xa5' * (length - len(message))
                    expected = bytearray(message + b'TAIL')
                    if header == 0x30 and function_id != 8:
                        struct.pack_into('<I', expected, 8, 0)
                    for trace, irq in ((stock, CODE + 0x2a3c), (rebuilt, self.symbols['npu_mailbox_interrupt'])):
                        trace.cpu.mem_write(COMMAND, message + b'TAIL')
                        trace.registers[trace.slot] = COMMAND
                        trace.registers[trace.slot + 4] = length
                        trace.registers[trace.slot + 12] = int(synchronous)
                        trace.outbound_reads = 0
                        trace.mmio.clear()
                        trace.call(irq, 8)
                        assert trace.cpu.mem_read(COMMAND, len(expected)) == expected
                    assert stock.mmio == rebuilt.mmio
                    assert rebuilt.cpu.mem_read(state, 68) == preserved_state
                    cases += 1
                if not synchronous:
                    continue
                original = struct.pack('<II', header, function_id) + b'unchanged outputs'
                for length in range(minimum):
                    rebuilt.cpu.mem_write(COMMAND, original)
                    assert rebuilt.call(self.symbols['npu_mbox_dispatch_shared'], COMMAND, length, 0) == 0
                    assert rebuilt.cpu.mem_read(COMMAND, len(original)) == original
                    assert rebuilt.cpu.mem_read(state, 68) == preserved_state
                    guards += 1
        return cases, guards

    def wifi_setter(self, header, function_id, payload, synchronous):
        stock, rebuilt = self.make(status=int(synchronous))
        stock.cpu.mem_write(GLOBAL, self.stock_data)
        stock.word(STOCK_GP - 0x728, CODE + 0x2804)
        rebuilt.call(self.symbols['npu_mailbox_init'])
        rebuilt.mmio.clear()
        message = struct.pack('<III', header, function_id, payload).ljust(0x1250, b'\0')
        state = rebuilt.call(self.symbols['npu_wifi_state'])
        initial = (0xA5, 0xA51876CD, 0x5A, 0x38, 0x52A00000, 0x4A, 0x20100340, 0x24100340)
        state_format = f'<{len(initial)}I'
        for (address, width), value in zip(STOCK_WIFI_FIELDS, initial):
            stock.cpu.mem_write(address, value.to_bytes(width, 'little'))
        rebuilt.cpu.mem_write(state, struct.pack(state_format, *initial))
        initial_ring = struct.pack('<4I', 0xCAFE0001, 0xCAFE0002, 0xCAFE0003, 0xCAFE0004)
        for trace in (stock, rebuilt):
            trace.cpu.mem_write(COMMAND, message)
            trace.registers[trace.slot + 4] = len(message)
            if function_id == 0:
                trace.cpu.mem_map(payload & ~0xFFF, 0x1000)
                trace.cpu.mem_write(payload, initial_ring)
        stock.call(CODE + 0x2A3C, 8)
        rebuilt.call(self.symbols['npu_mailbox_interrupt'], 8)
        stock_state = tuple(int.from_bytes(stock.cpu.mem_read(address, width), 'little')
                            for address, width in STOCK_WIFI_FIELDS)
        rebuilt_state = struct.unpack(state_format, rebuilt.cpu.mem_read(state, struct.calcsize(state_format)))
        assert stock_state == rebuilt_state, (header, function_id, payload, stock_state, rebuilt_state)
        assert stock.mmio == rebuilt.mmio, (function_id, synchronous, stock.mmio, rebuilt.mmio)
        for trace in (stock, rebuilt):
            assert trace.cpu.mem_read(COMMAND, len(message)) == message
            assert not trace.callbacks
            if function_id == 0:
                expected_ring = initial_ring[:8] + struct.pack('<I', 767) + initial_ring[12:]
                assert trace.cpu.mem_read(payload, len(expected_ring)) == expected_ring

    def wifi_statistics_reply(self, stock, rebuilt, selector=0, synchronous=True):
        message = struct.pack('<II', 0xa5000030 | selector, 2) + b'\xa5' * (0x1250 - 8)
        globals_before = [bytes(trace.cpu.mem_read(GLOBAL, 0x8000)) for trace in (stock, rebuilt)]
        for trace, irq in ((stock, CODE + 0x2a3c), (rebuilt, self.symbols['npu_mailbox_interrupt'])):
            trace.cpu.mem_write(COMMAND, message + b'GET2-T A I L!!!!')
            trace.registers[trace.slot + 4] = len(message)
            trace.registers[trace.slot + 12] = int(synchronous)
            trace.outbound_reads = 0
            trace.mmio.clear()
            trace.call(irq, 8, step_limit=100000)
            assert trace.cpu.mem_read(COMMAND + len(message), 16) == b'GET2-T A I L!!!!'
        assert stock.mmio == rebuilt.mmio
        responses = [bytes(trace.cpu.mem_read(COMMAND, len(message))) for trace in (stock, rebuilt)]
        assert responses[0] == responses[1], [(hex(index), original, replacement)
                                             for index, (original, replacement) in enumerate(zip(*responses))
                                             if original != replacement][:30]
        assert responses[0][:16] == message[:16]
        for trace, before in zip((stock, rebuilt), globals_before):
            after = bytearray(trace.cpu.mem_read(GLOBAL, 0x8000))
            if not trace.stock:
                snapshot = self.symbols['mailbox_snapshots'] - GLOBAL
                after[snapshot:snapshot + 20] = before[snapshot:snapshot + 20]
            assert after == before
        return responses[0]

    def wifi_statistics_seed(self, stock, rebuilt):
        channel_bases = (GLOBAL + 0x35b0, GLOBAL + 0x3690, GLOBAL + 0x2df8, GLOBAL + 0x2ea0)
        total_bases = (GLOBAL + 0x2f40, GLOBAL + 0x3660, GLOBAL + 0x3658, GLOBAL + 0x2f68)
        lane_bases = (GLOBAL + 0x1e50, GLOBAL + 0x1650)
        for trace in (stock, rebuilt):
            for group in range(4):
                channels = channel_bases[group] if trace.stock else self.symbols['wifi_rx_statistics_channels'] + group * 128
                for lane in range(16):
                    trace.cpu.mem_write(channels + lane * 8, struct.pack('<II', 0xffffffff, 0xffffffff - group))
                totals = total_bases[group] if trace.stock else self.symbols['wifi_rx_statistics_totals'] + group * 8
                trace.cpu.mem_write(totals, struct.pack('<II', 0xffffffff, 0xffffffff - group))
            for group in range(2):
                flags = GLOBAL + (0x3730, 0x358c)[group] if trace.stock else self.symbols['wifi_rx_statistics_flags'] + group * 16
                trace.cpu.mem_write(flags, bytes(range(group * 16, group * 16 + 16)))
                lanes = lane_bases[group] if trace.stock else self.symbols['wifi_rx_statistics_lanes'] + group * 2048
                for lane in range(256):
                    trace.cpu.mem_write(lanes + lane * 8, struct.pack('<II', 0xffffffff, 0xffffffff - group))

    def wifi_statistics(self, selector, synchronous, seeded):
        stock, rebuilt = self.make(status=int(synchronous))
        stock.cpu.mem_write(GLOBAL, self.stock_data)
        stock.word(STOCK_GP - 0x728, CODE + 0x2804)
        rebuilt.call(self.symbols['npu_mailbox_init'])
        if seeded:
            self.wifi_statistics_seed(stock, rebuilt)
        for trace in (stock, rebuilt):
            trace.semaphore_granted = False
        self.wifi_statistics_reply(stock, rebuilt, selector, synchronous)
        if not seeded:
            for length in (8, 12, 0x250, 0x124f):
                message = struct.pack('<II', 0x3f, 2) + b'\xce' * (0x1250 - 8)
                rebuilt.cpu.mem_write(COMMAND, message)
                assert rebuilt.call(self.symbols['npu_mbox_dispatch_shared'], 0, length, 0) == 0
                assert rebuilt.cpu.mem_read(COMMAND, len(message)) == message

    def wifi_statistics_short(self, selector, group4, length):
        stock, rebuilt, bases = self.wifi_rx_rings(2, (1, 0), (768, 768), True)
        self.wifi_statistics_seed(stock, rebuilt)
        old_id = 0 if selector else 768
        source = COMMAND | ((HOST_RX_SOURCE + old_id * 2048) & 0x3fffffff)
        rebuilt.cpu.mem_map(source, 0x1000)
        rebuilt.cpu.mem_write(source, struct.pack('<5I', length, int(group4) << 14, 1, 0, 0))
        rebuilt.word(bases[selector] + 4, 0xc0000000 | length << 16)
        before = bytes(rebuilt.cpu.mem_read(GLOBAL, 0x8000))
        assert rebuilt.call(self.symbols['npu_wifi_rx_take_single'], selector, FIXTURE) == 1
        assert rebuilt.call(self.symbols['npu_wifi_rx_route_single'], selector, FIXTURE, FIXTURE + 8) == 1
        for name, size in (('wifi_rx_statistics_channels', 512), ('wifi_rx_statistics_flags', 32),
                           ('wifi_rx_statistics_totals', 32), ('wifi_rx_statistics_lanes', 4096)):
            offset = self.symbols[name] - GLOBAL
            assert rebuilt.cpu.mem_read(self.symbols[name], size) == before[offset:offset + size]

    def wifi_sram_diagnostic(self, selector, synchronous, cold, uart_ready=True, records=None, stop_after=None, recorded_count=None):
        stock, rebuilt = self.make(status=int(synchronous))
        stock.cpu.mem_write(GLOBAL, self.stock_data)
        stock.word(STOCK_GP - 0x728, CODE + 0x2804)
        rebuilt.call(self.symbols['npu_mailbox_init'])
        for trace in (stock, rebuilt):
            trace.semaphore_indices = (18, 28, 29, 30)
        if cold:
            self.init_wifi_memory(stock, rebuilt, 0x10, 0)
        else:
            for trace in (stock, rebuilt):
                trace.cpu.mem_map(SRAM, SRAM_SIZE)
        console = 0x1fbf0000
        output = bytearray()
        polls = []
        stock_messages = []

        def stock_log(cpu, address, size, context):
            stock_messages.append(tuple(cpu.reg_read(register) for register in
                                        (UC_RISCV_REG_A1, UC_RISCV_REG_A2, UC_RISCV_REG_A3)))

        stock.cpu.hook_add(UC_HOOK_CODE, stock_log, begin=CODE + 0x3664, end=CODE + 0x3664)

        def uart_read(cpu, offset, size, context):
            assert offset == 0x14 and size == 4
            polls.append(offset)
            return 0x20 if uart_ready and (stop_after is None or len(output) < stop_after) else 0

        def uart_write(cpu, offset, size, value, context):
            assert offset == 0 and size == 4 and 0 <= value <= 255
            output.append(value)

        def wrong_read(cpu, offset, size, context):
            raise AssertionError(('SRAM diagnostic internal UART read', offset, size))

        def wrong_write(cpu, offset, size, value, context):
            raise AssertionError(('SRAM diagnostic internal UART write', offset, size, value))

        rebuilt.cpu.mmio_map(console, 0x1000, uart_read, None, uart_write, None)
        rebuilt.cpu.mmio_map(TIMER, 0x1000, wrong_read, None, wrong_write, None)
        if records is not None:
            table = b''.join(struct.pack('<H2xI', kind, address) for kind, address in records)
            stock.cpu.mem_write(GLOBAL + 0x2abc, table)
            count = len(records) if recorded_count is None else recorded_count
            stock.word(GLOBAL + 0x2aac, count)
            rebuilt.cpu.mem_write(self.symbols['sram_records'], table)
            rebuilt.word(self.symbols['sram_record_count'], count)
        for trace in (stock, rebuilt):
            trace.semaphore_granted = False
        message = struct.pack('<5I', 0xa5000030 | selector, 9, 0xdeadbeef, 0xcafefeed, 0xa5a5a5a5)
        for trace in (stock, rebuilt):
            trace.cpu.mem_write(COMMAND, message)
            trace.registers[trace.slot + 4] = len(message)
            trace.registers[trace.slot + 12] = int(synchronous)
            trace.outbound_reads = 0
            trace.mmio.clear()
        globals_before = [bytes(trace.cpu.mem_read(GLOBAL, 0x8000)) for trace in (stock, rebuilt)]
        sram_before = [bytes(trace.cpu.mem_read(SRAM, SRAM_SIZE)) for trace in (stock, rebuilt)]
        stock.call(CODE + 0x2a3c, 8, step_limit=200000)
        rebuilt.call(self.symbols['npu_mailbox_interrupt'], 8, step_limit=200000)
        assert stock.mmio == rebuilt.mmio
        for trace, before, sram in zip((stock, rebuilt), globals_before, sram_before):
            assert trace.cpu.mem_read(COMMAND, len(message)) == message[:8] + bytes(4) + message[12:]
            after = bytearray(trace.cpu.mem_read(GLOBAL, 0x8000))
            if not trace.stock:
                snapshot = self.symbols['mailbox_snapshots'] - GLOBAL
                after[snapshot:snapshot + 20] = before[snapshot:snapshot + 20]
            assert after == before, (trace.stock, [(hex(GLOBAL + index), prior, current)
                                                  for index, (prior, current) in enumerate(zip(before, after))
                                                  if prior != current])
            assert trace.cpu.mem_read(SRAM, SRAM_SIZE) == sram
        used = struct.unpack('<I', rebuilt.cpu.mem_read(self.symbols['sram_used'], 4))[0]
        messages = [(SRAM, SRAM_SIZE, used)]
        records = struct.iter_unpack('<H2xI', rebuilt.cpu.mem_read(self.symbols['sram_records'], 100 * 8))
        for index, (kind, address) in enumerate(records):
            if address == 0:
                break
            messages.append((index, kind, address))
        assert stock_messages == messages
        if uart_ready:
            expected = f'base={SRAM:08x} total={SRAM_SIZE:08x} used={used:08x}\r\n'
            records = struct.iter_unpack('<H2xI', rebuilt.cpu.mem_read(self.symbols['sram_records'], 100 * 8))
            for index, (kind, address) in enumerate(records):
                if address == 0:
                    break
                expected += f'index={index:08x} type={kind:08x} base={address:08x}\r\n'
            assert output == expected.encode()[:stop_after], (output, expected)
            assert len(polls) == len(output) + (4096 if stop_after is not None else 0)
        else:
            assert output == b''
            assert len(polls) == 4096
        if not cold:
            for length in (8, 9, 11):
                rebuilt.cpu.mem_write(COMMAND, message)
                assert rebuilt.call(self.symbols['npu_mbox_dispatch_shared'], 0, length, 0) == 0
                assert rebuilt.cpu.mem_read(COMMAND, len(message)) == message
        rebuilt.cpu.mem_write(COMMAND, struct.pack('<4I', 0x30, 1, 0xdeadbeef, 0xcafefeed))
        assert rebuilt.call(self.symbols['npu_mbox_dispatch_shared'], 0, 16, 0) == 1
        assert rebuilt.cpu.mem_read(COMMAND + 8, 8) == struct.pack('<II', 0xde, 0xd05)

    def wifi_counters(self, selectors, synchronous, used=0, records=(), cold=False, function_id=3):
        stock, rebuilt = self.make(status=int(synchronous))
        stock.cpu.mem_write(GLOBAL, self.stock_data)
        stock.word(STOCK_GP - 0x728, CODE + 0x2804)
        stock.word(GLOBAL + 0x2AA4, 18)
        rebuilt.call(self.symbols['npu_mailbox_init'])
        stock_state = (GLOBAL + 0x2AB8, GLOBAL + 0x2AAC, GLOBAL + 0x2ABC)
        rebuilt_state = tuple(self.symbols[name] for name in ('sram_used', 'sram_record_count', 'sram_records'))
        for trace, (used_address, count_address, records_address) in zip((stock, rebuilt),
                                                                         (stock_state, rebuilt_state)):
            trace.semaphore_indices = (18, 28, 29, 30)
            trace.word(used_address, used)
            trace.word(count_address, len(records))
            for index, (sram_id, address) in enumerate(records):
                trace.cpu.mem_write(records_address + index * 8, struct.pack('<H2xI', sram_id, address))
        if cold:
            self.init_wifi_memory(stock, rebuilt)
            expected_arena = bytearray(SRAM_SIZE)
            for offset, count in ((0, 3000), (0x1F100, 2000), (0x200A0, 5000)):
                struct.pack_into(f'<{count}H', expected_arena, offset, *range(count))
            assert stock.cpu.mem_read(SRAM, SRAM_SIZE) == expected_arena
            assert rebuilt.cpu.mem_read(SRAM, SRAM_SIZE) == expected_arena
            lock_start = 0x180 + 18 * 4
            lock_status = 18 * 4
            lock_end = 0x200 + 18 * 4
            assert rebuilt.mmio[-18:] == [(operation, SEMAPHORE + offset, value)
                                          for operation, offset, value in (('write', lock_start, 0x40),
                                                                          ('read', lock_status, 0x10000),
                                                                          ('write', lock_end, 0))] * 6
            rebuilt.mmio.clear()
            rebuilt.call(self.symbols['npu_wifi_memory_init'])
            assert not rebuilt.mmio
        for selector in selectors:
            message = struct.pack('<4I', 0x30 | selector, function_id, 0xDEADBEEF, 0xCAFE1234)
            for trace in (stock, rebuilt):
                trace.cpu.mem_write(COMMAND, message)
                trace.registers[trace.slot + 4] = len(message)
                trace.registers[trace.slot + 12] = int(synchronous)
                trace.outbound_reads = 0
                trace.mmio.clear()
            stock.call(CODE + 0x2A3C, 8)
            rebuilt.call(self.symbols['npu_mailbox_interrupt'], 8)
            responses = [bytes(trace.cpu.mem_read(COMMAND, len(message))) for trace in (stock, rebuilt)]
            assert responses[0] == responses[1], (selectors, selector, used, responses)
            assert responses[0][:8] == message[:8] and responses[0][12:] == message[12:]
            assert stock.mmio == rebuilt.mmio, (selector, used, stock.mmio, rebuilt.mmio)
            for stock_address, rebuilt_address, size in zip(stock_state, rebuilt_state, (4, 4, 800)):
                assert stock.cpu.mem_read(stock_address, size) == rebuilt.cpu.mem_read(rebuilt_address, size), (
                    selector, used, hex(stock_address))

    def init_wifi_memory(self, stock, rebuilt, revision=0x10, strap=0):
        for trace in (stock, rebuilt):
            trace.cpu.mem_map(SRAM, SRAM_SIZE)
            trace.cpu.mem_write(SRAM, b'\xa5' * SRAM_SIZE)
        for trace in (stock, rebuilt):
            trace.cpu.mem_map(CHIP, 0x1000)
            trace.word(CHIP + 0x64, revision << 16)
            trace.word(CHIP + 0x284, strap)
        for address in (0x43DC, 0x3958, 0x8EAC):
            stock.call(CODE + address, step_limit=1000000)
        rebuilt.call(self.symbols['npu_wifi_memory_init'], step_limit=1000000)

    def wifi_rx_rings(self, port, order, counts, synchronous, revision=0x10, strap=0, watch_wcid_init=False):
        stock, rebuilt = self.make(status=int(synchronous))
        stock.cpu.mem_write(GLOBAL, self.stock_data)
        stock.word(GLOBAL + 0x37AC, 30)
        stock.word(STOCK_GP - 0x728, CODE + 0x2804)
        rebuilt.call(self.symbols['npu_mailbox_init'])
        for trace in (stock, rebuilt):
            trace.semaphore_indices = (18, 28, 29, 30)
            for address in PCIE_MAPPERS + PCIE_RX_CSR:
                trace.cpu.mem_map(address & ~0xFFF, 0x1000)
        self.init_wifi_memory(stock, rebuilt, revision, strap)

        def request(header, function, payload=0):
            message = struct.pack('<4I', header, function, payload, 0xCAFE1234)
            for trace in (stock, rebuilt):
                trace.cpu.mem_write(COMMAND, message)
                trace.registers[trace.slot + 4] = len(message)
                trace.registers[trace.slot + 12] = int(synchronous)
                trace.outbound_reads = 0
                trace.mmio.clear()
            stock.call(CODE + 0x2A3C, 8, step_limit=500000)
            rebuilt.call(self.symbols['npu_mailbox_interrupt'], 8, step_limit=500000)
            assert [entry for entry in stock.mmio if entry[1] < 0x100] == [
                entry for entry in rebuilt.mmio if entry[1] < 0x100], (port, header, function)
            responses = [trace.cpu.mem_read(COMMAND, len(message)) for trace in (stock, rebuilt)]
            assert responses[0] == responses[1], (port, header, function, responses)
            return struct.unpack_from('<I', responses[0], 8)[0]

        addresses = (SRAM + 0x77A0, SRAM + 0x1780)
        descriptor = struct.pack('<IIII', 0xC0DEC0DE, 0xFFFFBEEF, 0x12345678, 0xABCDEF00)
        for trace in (stock, rebuilt):
            for address in addresses:
                trace.cpu.mem_write(address, descriptor * 768)
        assert request(0x30, 4) == request(0x31, 4) == 0x457
        request(0x10, 8, 0x92A00000)
        request(0x11, 5, 2)
        request(0x10, 14, port)
        for selector, address in enumerate(PCIE_RX_CSR):
            request(0x10 | selector, 0, address)
            request(0x30 | selector, 3)
        next_id = 0
        for selector, count in zip(order, counts):
            if watch_wcid_init:
                wcid_address = request(0x30 | selector, 5) | 0x20000000
                assert SRAM <= wcid_address <= SRAM + SRAM_SIZE - 1024
                writes = ([], [])

                def record(cpu, access, address, size, value, log):
                    if not checked_bank_message(cpu, address, size, value):
                        log.append((address, size, value))

                for trace, log in zip((stock, rebuilt), writes):
                    trace.cpu.mem_write(wcid_address, b'\xa5' * 1024)
                    trace.cpu.hook_add(UC_HOOK_MEM_WRITE, record, log, begin=wcid_address, end=wcid_address + 1023)
                assert request(0x30 | selector, 5) == (wcid_address & 0x1FFFFFFF)
                assert writes == ([], [])
            request(0x10 | selector, 1, count)
            if watch_wcid_init:
                assert writes[0] == writes[1] == [(wcid_address + offset, 4, 0) for offset in range(0, 1024, 4)]
            assert request(0x30 | selector, 4) == addresses[selector] & 0x1FFFFFFF
            actual = [trace.cpu.mem_read(addresses[selector], len(descriptor) * 768)
                      for trace in (stock, rebuilt)]
            assert actual[0] == actual[1], (port, selector, count, actual[0][:16], actual[1][:16])
            expected = bytearray(descriptor * 768)
            for index in range(count):
                offset = index * 16
                struct.pack_into('<I', expected, offset, 0x92A00000 + (next_id + index) * 2048)
                struct.pack_into('<H', expected, offset + 6, 0x467C)
            assert actual[0] == expected
            for controller in PCIE_MAPPERS:
                assert stock.cpu.mem_read(controller + 0x30, 8) == rebuilt.cpu.mem_read(controller + 0x30, 8)
            stock_ids = (GLOBAL + 0x2F74 if selector == 1 else
                         struct.unpack('<I', stock.cpu.mem_read(GLOBAL + 0x3680, 4))[0])
            rebuilt_ids = self.symbols['wifi_rx_rings'] + selector * (4 + 768 * 2) + 4
            expected_ids = struct.pack(f'<{count}H', *range(next_id, next_id + count))
            assert stock.cpu.mem_read(stock_ids, count * 2) == expected_ids
            assert rebuilt.cpu.mem_read(rebuilt_ids, count * 2) == expected_ids
            stock_arena = struct.unpack('<I', stock.cpu.mem_read(GLOBAL + 0x2AB8, 4))[0]
            rebuilt_arena = struct.unpack('<I', rebuilt.cpu.mem_read(self.symbols['sram_used'], 4))[0]
            stock_total = struct.unpack('<I', stock.cpu.mem_read(GLOBAL + 0x2AAC, 4))[0]
            rebuilt_total = struct.unpack('<I', rebuilt.cpu.mem_read(self.symbols['sram_record_count'], 4))[0]
            assert stock_arena == rebuilt_arena and stock_total == rebuilt_total, (port, selector, stock_arena,
                                                                                   rebuilt_arena, stock_total, rebuilt_total)
            stock_table = stock.cpu.mem_read(GLOBAL + 0x2ABC, stock_total * 8)
            rebuilt_table = rebuilt.cpu.mem_read(self.symbols['sram_records'], rebuilt_total * 8)
            assert stock_table == rebuilt_table, (port, selector, list(struct.iter_unpack('<H2xI', stock_table)),
                                                  list(struct.iter_unpack('<H2xI', rebuilt_table)))
            stock_memory = stock.cpu.mem_read(SRAM, stock_arena)
            rebuilt_memory = rebuilt.cpu.mem_read(SRAM, rebuilt_arena)
            assert stock_memory == rebuilt_memory, (port, selector,
                next((hex(SRAM + offset), source, dest) for offset, (source, dest) in
                     enumerate(zip(stock_memory, rebuilt_memory)) if source != dest))
            next_id += count
        assert request(0x3F, 4) == addresses[0] & 0x1FFFFFFF
        return stock, rebuilt, addresses

    def wifi_rx_single(self, selector, index, batch, read, write, rx_length):
        stock, rebuilt, bases = self.wifi_rx_rings(2, (1, 0), (768, 768), True)
        stock.rx_handoffs = []
        stock.cpu.mem_write(GLOBAL + 0x35C9, b'\x00')
        stock.cpu.mem_write(GLOBAL + 0x3668, b'\x01')
        stock.word(GLOBAL + (0x2F30 if selector == 0 else 0x2DE0), index)
        stock.cpu.mem_write(GLOBAL + 0x37CA, bytes([batch]))
        stock.cpu.mem_write(GLOBAL + 0x2A80, struct.pack('<H', read))
        stock.cpu.mem_write(GLOBAL + 0x2A68, struct.pack('<H', write))
        cursor = self.symbols['wifi_rx_cursors'] + selector * 20
        rebuilt.cpu.mem_write(cursor + 8, struct.pack('<II', index, batch))
        rebuilt.word(self.symbols['wifi_pool_read'], read)
        rebuilt.word(self.symbols['wifi_pool_write'], write)

        descriptor = bases[selector] + index * 16
        index_register = PCIE_RX_CSR[selector] + 8
        pool = SRAM
        old_id = (768 if selector == 0 else 0) + index
        descriptor_seed = struct.pack('<4I', HOST_RX_SOURCE + old_id * 2048,
                                      0x467CBEEF if rx_length is None else 0xC000BEEF | rx_length << 16,
                                      0x01234567, 0xDEADBEEF)
        logs = ([], [])

        def record_write(cpu, access, address, size, value, log):
            if not checked_bank_message(cpu, address, size, value):
                log.append((address, size, value))

        for trace, log in zip((stock, rebuilt), logs):
            trace.cpu.mem_write(descriptor, descriptor_seed)
            trace.word(index_register, 0x2FF)
            regions = [(bases[selector], bases[selector] + 768 * 16 - 1),
                       (index_register, index_register + 3), (pool, pool + 5999)]
            if selector == 0:
                ledger = struct.unpack('<I', stock.cpu.mem_read(GLOBAL + 0x3680, 4))[0]
                regions.append((ledger, ledger + 1535))
            for start, end in regions:
                trace.cpu.hook_add(UC_HOOK_MEM_WRITE, record_write, log, begin=start, end=end)

        stock.call(CODE + (0x7A56 if selector == 0 else 0x7D40), step_limit=100000)
        result = rebuilt.call(self.symbols['npu_wifi_rx_take_single'], selector, FIXTURE)
        exhausted = (read + 1) % 3000 == write
        expected_result = 0 if rx_length is None else 2 if exhausted else 1
        assert result == expected_result
        assert logs[0] == logs[1], (selector, index, batch, read, write, rx_length, logs)
        assert stock.cpu.mem_read(descriptor, 16) == rebuilt.cpu.mem_read(descriptor, 16)
        assert stock.cpu.mem_read(GLOBAL + 0x2A80, 2) == rebuilt.cpu.mem_read(self.symbols['wifi_pool_read'], 2)
        expect_next = index if rx_length is None else (index + 1) % 768
        assert rebuilt.cpu.mem_read(cursor + 8, 4) == struct.pack('<I', expect_next)
        assert stock.cpu.mem_read(GLOBAL + (0x2F30 if selector == 0 else 0x2DE0), 4) == struct.pack('<I', expect_next)
        if expected_result != 1:
            assert not stock.rx_handoffs and rebuilt.cpu.mem_read(FIXTURE, 8) == bytes(8)
            return

        assert stock.rx_handoffs == [(old_id, rx_length, selector)]
        assert rebuilt.cpu.mem_read(FIXTURE, 8) == struct.pack('<IHH', 0x52A00000 + old_id * 2048,
                                                              old_id, rx_length)
        assert not any(pool <= address < pool + 6000 for address, _, _ in logs[1])
        for log in logs:
            log.clear()
        rebuilt.semaphore_granted = False
        assert rebuilt.call(self.symbols['npu_wifi_rx_return'], old_id) == 0xFFFFFFFE
        assert not logs[1]
        rebuilt.semaphore_granted = True
        stock.call(CODE + 0x378A, old_id)
        assert rebuilt.call(self.symbols['npu_wifi_rx_return'], old_id) == 0
        assert rebuilt.call(self.symbols['npu_wifi_rx_return'], old_id) == 0xFFFFFFFF
        assert logs[0] == logs[1] == [(pool + write * 2, 2, old_id)]
        assert stock.cpu.mem_read(GLOBAL + 0x2A68, 2) == rebuilt.cpu.mem_read(self.symbols['wifi_pool_write'], 2)

    def wifi_rx_single_guards(self):
        _, rebuilt, bases = self.wifi_rx_rings(2, (1, 0), (768, 768), True)
        take = self.symbols['npu_wifi_rx_take_single']
        release = self.symbols['npu_wifi_rx_return']
        read_index = self.symbols['wifi_pool_read']
        write_index = self.symbols['wifi_pool_write']
        assert rebuilt.call(take, 2, FIXTURE) == 0xFFFFFFFF
        assert rebuilt.call(take, 0, 0) == 0xFFFFFFFF
        assert rebuilt.call(release, 3000) == 0xFFFFFFFF
        assert rebuilt.call(release, 768) == 0xFFFFFFFF

        for status, granted, expected in ((0x8040BEEF, True, 3), (0xC000BEEF, True, 0xFFFFFFFF),
                                          (0xC67DBEEF, True, 0xFFFFFFFF), (0xC040BEEF, False, 0xFFFFFFFE)):
            rebuilt.word(bases[0] + 4, status)
            descriptor = bytes(rebuilt.cpu.mem_read(bases[0], 16))
            rebuilt.semaphore_granted = granted
            assert rebuilt.call(take, 0, FIXTURE) == expected
            assert rebuilt.cpu.mem_read(bases[0], 16) == descriptor
            assert rebuilt.cpu.mem_read(read_index, 4) == struct.pack('<I', 1536)
            assert rebuilt.cpu.mem_read(write_index, 4) == bytes(4)
            assert rebuilt.cpu.mem_read(FIXTURE, 8) == bytes(8)
        rebuilt.semaphore_granted = True
        assert rebuilt.call(take, 0, FIXTURE) == 1
        assert rebuilt.cpu.mem_read(FIXTURE, 8) == struct.pack('<IHH', 0x52B80000, 768, 64)

    def wifi_rx_work(self, selector, at_end, behavior, metadata):
        stock, rebuilt, bases = self.wifi_rx_rings(2, (1, 0), (768, 768), True)
        length = 97
        old_id = 768 if selector == 0 else 0
        source = HOST_RX_SOURCE + old_id * 2048
        payload = bytes((index * 7 + 13) & 0xFF for index in range(length))
        queue_count = 128 if selector == 0 else 256
        work_index = queue_count - 1 if at_end else 0
        stock_producer = GLOBAL + (0x35A6 if selector == 0 else 0x2DF2)
        stock_consumer = GLOBAL + (0x2F48 if selector == 0 else 0x359C)
        work_address = struct.unpack('<I', stock.cpu.mem_read(GLOBAL + (0x2DEC if selector == 0 else 0x2F3C), 4))[0]
        work_slot = work_address + work_index * 16
        rebuilt_work = self.symbols['wifi_rx_direct'] + selector * 16
        host_ring = COMMAND | (HOST_RX_RING_BASES[selector] & 0x3FFFFFFF)
        host_producer = HOST_RX + 0x188 + selector * 16
        host_index = 511 if at_end else 0
        host_slot = host_ring + host_index * 24
        stock.word(GLOBAL + 0x2E94, 29)
        stock.cpu.mem_write(stock_producer, struct.pack('<H', work_index))
        stock.cpu.mem_write(stock_consumer, struct.pack('<H', work_index))
        stock.cpu.mem_write(GLOBAL + 0x35C9, b'\x00')
        stock.cpu.mem_write(GLOBAL + 0x3668, b'\x01')
        stock.rx_handoffs = []
        stock.rx_classifier_result = 0xFFFFFFFE if metadata else 0
        rebuilt.cpu.mem_write(rebuilt_work + 4, struct.pack('<II', work_index, work_index))

        def record_write(cpu, access, address, size, value, log):
            if not checked_bank_message(cpu, address, size, value):
                log.append((address, size, value))

        logs = ([], [])
        for trace, log in zip((stock, rebuilt), logs):
            self.map_host_rx_rings(trace)
            trace.word(host_producer, host_index)
            trace.word(host_slot + 12, HOST_RX_DESTINATION)
            if behavior == 'host_busy':
                trace.word(host_ring + (host_index + 2) % 512 * 24, 1)
            if behavior == 'work_busy':
                trace.cpu.mem_write(work_slot + 10, b'\x03')
            trace.word(bases[selector] + 4, 0xC000BEEF | length << 16)
            self.host_rx_dma_fixture(trace, log, payload, completes=behavior != 'dma_stall', source=source,
                                     lock_after_copy=behavior == 'release_retry' and trace is rebuilt)
            for start, end in ((work_slot, work_slot + 15), (host_slot, host_slot + 23),
                               (host_producer, host_producer + 3), (SRAM, SRAM + 5999)):
                trace.cpu.hook_add(UC_HOOK_MEM_WRITE, record_write, log, begin=start, end=end)

        stock.call(CODE + 0x9D6A)
        drain = self.symbols['npu_wifi_rx_drain_host']
        enqueue = self.symbols['npu_wifi_rx_enqueue_host']
        release = self.symbols['npu_wifi_rx_return']
        if behavior != 'work_busy':
            assert rebuilt.call(drain, selector) == 0
        stock.call(CODE + (0x7A56 if selector == 0 else 0x7D40), step_limit=100000)
        assert stock.rx_handoffs == [(old_id, length, selector)]
        assert rebuilt.call(self.symbols['npu_wifi_rx_take_single'], selector, FIXTURE) == 1
        status = rebuilt.call(enqueue, selector, FIXTURE, 0, 0, stock.rx_classifier_result)
        if behavior == 'work_busy':
            assert status == 3
            assert rebuilt.call(release, old_id) == 0
            assert logs[0] == logs[1] == [(SRAM, 2, old_id)]
            assert stock.cpu.mem_read(work_slot, 16) == rebuilt.cpu.mem_read(work_slot, 16)
            return
        assert status == 1
        assert logs[0] == logs[1] == [(work_slot + 12, 1, metadata), (work_slot + 6, 2, length),
                                     (work_slot + 8, 2, length), (work_slot, 4, old_id),
                                     (work_slot + 4, 2, 0), (work_slot + 11, 1, 0), (work_slot + 10, 1, 3)]
        assert rebuilt.call(enqueue, selector, FIXTURE, 0, 0, 0) == 0xFFFFFFFF
        assert rebuilt.call(release, old_id) == 0xFFFFFFFF
        for log in logs:
            log.clear()

        if behavior == 'dma_stall':
            assert rebuilt.call(drain, selector, step_limit=100000) == 4
            assert rebuilt.call(drain, selector) == 4
            assert rebuilt.call(release, old_id) == 0xFFFFFFFF
            assert logs[1] == [(HOST_RX_DMA + 0x30, 4, source),
                               (HOST_RX_DMA + 0x34, 4, HOST_RX_DESTINATION),
                               (HOST_RX_DMA + 0x38, 4, (length << 16) | 0x23)]
            assert rebuilt.cpu.mem_read(work_slot + 10, 1) == b'\x03'
            assert rebuilt.cpu.mem_read(host_slot, 12) == bytes(12)
            return

        stock.call(CODE + 0x4E7A, selector, step_limit=100000)
        status = rebuilt.call(drain, selector, step_limit=100000)
        if behavior == 'release_retry':
            assert status == 0xFFFFFFFE
            assert rebuilt.cpu.mem_read(work_slot + 10, 1) == b'\x03'
            assert rebuilt.cpu.mem_read(self.symbols['wifi_pool_write'], 4) == bytes(4)
            rebuilt.semaphore_granted = True
            status = rebuilt.call(drain, selector)
        assert status == (2 if behavior == 'host_busy' else 1)
        assert logs[0] == logs[1], (selector, behavior, logs)
        assert rebuilt.call(drain, selector) == 0
        assert rebuilt.call(release, old_id) == 0xFFFFFFFF
        assert stock.cpu.mem_read(host_slot, 24) == rebuilt.cpu.mem_read(host_slot, 24)
        assert stock.cpu.mem_read(work_slot, 16) == rebuilt.cpu.mem_read(work_slot, 16)
        copied = bytes(length) if behavior == 'host_busy' else payload
        assert rebuilt.cpu.mem_read(HOST_RX_DESTINATION, length) == copied
        next_index = (work_index + 1) % queue_count
        assert stock.cpu.mem_read(stock_producer, 2) == stock.cpu.mem_read(stock_consumer, 2) == struct.pack('<H', next_index)
        assert rebuilt.cpu.mem_read(rebuilt_work + 4, 8) == struct.pack('<II', next_index, next_index)

    def wifi_rx_pool_exhaustion(self, selector, available):
        _, rebuilt = self.make()
        rebuilt.semaphore_indices = (18, 28)
        rebuilt.cpu.mem_map(SRAM, SRAM_SIZE)
        for address in PCIE_MAPPERS + PCIE_RX_CSR + (CHIP,):
            rebuilt.cpu.mem_map(address & ~0xFFF, 0x1000)
        rebuilt.word(CHIP + 0x64, 0x00100000)
        rebuilt.call(self.symbols['npu_wifi_memory_init'], step_limit=1000000)
        rebuilt.call(self.symbols['npu_mailbox_init'])

        def request(header, function, value):
            rebuilt.cpu.mem_write(COMMAND, struct.pack('<III', header, function, value))
            result = rebuilt.call(self.symbols['npu_mbox_dispatch_shared'], 0, 12, 0, step_limit=100000)
            return result, struct.unpack('<I', rebuilt.cpu.mem_read(COMMAND + 8, 4))[0]

        assert request(0x10, 8, 0x92A00000)[0] == 1
        assert request(0x11, 5, 2)[0] == 1
        assert request(0x10, 14, 2)[0] == 1
        assert request(0x10 | selector, 0, PCIE_RX_CSR[selector])[0] == 1
        read_index = self.symbols['wifi_pool_read']
        rebuilt.word(read_index, 2999 - available)
        base = SRAM + (0x1780 if selector == 1 else 0x77A0)
        assert request(0x10 | selector, 1, 8) == (0, 8)
        assert request(0x30 | selector, 4, 0) == (1, 0x457)
        assert rebuilt.cpu.mem_read(base, 768 * 16) == bytes(768 * 16)
        assert rebuilt.cpu.mem_read(read_index, 4) == struct.pack('<I', 2999 - available)
        for controller in PCIE_MAPPERS:
            assert rebuilt.cpu.mem_read(controller + 0x30, 8) == bytes(8)
        if available:
            rebuilt.semaphore_granted = False
            assert request(0x10 | selector, 1, available) == (0, available)
            assert request(0x30 | selector, 4, 0) == (1, 0x457)
            assert rebuilt.cpu.mem_read(read_index, 4) == struct.pack('<I', 2999 - available)
            rebuilt.semaphore_granted = True
            assert request(0x10 | selector, 1, available) == (1, available)
            assert request(0x30 | selector, 4, 0) == (1, base & 0x1FFFFFFF)
            assert rebuilt.cpu.mem_read(read_index, 4) == struct.pack('<I', 2999)

    def wifi_rx_tdma_prepare(self, stock, rebuilt, start=None):
        writes = ([], [])

        def record_write(cpu, access, address, size, value, log):
            if not checked_bank_message(cpu, address, size, value):
                log.append((address, size, value))

        for trace, log in zip((stock, rebuilt), writes):
            trace.cpu.mem_map(TDMA & ~0xFFF, 0x3000)
            trace.cpu.hook_add(UC_HOOK_MEM_WRITE, record_write, log, begin=TDMA, end=TDMA + 0x7FF)
            if trace.stock or start is not None:
                for address in (PLIC_ENABLE, PLIC_DISABLE):
                    trace.cpu.mem_map(address, 0x1000)
            if start is not None:
                for address in (TDMA + 0x204, TDMA + 0x7E8, 0x1FB52230):
                    trace.word(address, start)
                trace.word(PLIC_ENABLE + 12, 0x2468)
                trace.word(PLIC_DISABLE + 12, 0x1357)
                for address in (0x1FB52230, PLIC_ENABLE + 12, PLIC_DISABLE + 12):
                    trace.cpu.hook_add(UC_HOOK_MEM_WRITE, record_write, log, begin=address, end=address + 3)
        if start is not None:
            stock.word(PLIC_PRIORITY + 96 * 4, 17)
        stock.call(CODE + 0xA9F0, step_limit=100000)
        prepare = self.symbols['npu_wifi_rx_tdma_prepare']
        function = prepare if start is None else self.symbols['npu_wifi_rx_tdma_start']
        assert rebuilt.call(function, step_limit=100000) == 0
        if start is None:
            assert writes[0][:10] == writes[1] and len(writes[1]) == 10, writes
        else:
            assert writes[0] == writes[1] and len(writes[1]) == 17, writes
            assert rebuilt.cpu.mem_read(PLIC_PRIORITY + 96 * 4, 4) == struct.pack('<I', 17)
        ring_base, ring_alt = struct.unpack('<II', stock.cpu.mem_read(GLOBAL + 0x3754, 8))
        assert ring_alt == ring_base + TDMA_RINGS_BYTES // 2
        assert rebuilt.cpu.mem_read(self.symbols['wifi_rx_tdma_base'], 4) == struct.pack('<I', ring_base)
        assert stock.cpu.mem_read(ring_base, TDMA_RINGS_BYTES) == rebuilt.cpu.mem_read(ring_base, TDMA_RINGS_BYTES)
        before = len(writes[1])
        assert rebuilt.call(prepare) == 0 and len(writes[1]) == before
        if start is not None:
            assert rebuilt.call(function) == 0 and len(writes[1]) == before
        return ring_base

    def wifi_rx_tdma_irq(self):
        stock, rebuilt, _ = self.wifi_rx_rings(2, (1, 0), (768, 768), True)
        ring = self.wifi_rx_tdma_prepare(stock, rebuilt, start=0)
        interrupt = TDMA + 0x220
        writes = []
        rebuilt.cpu.mem_map(PLIC_CLAIM & ~0xFFF, 0x1000)

        def record(cpu, access, address, size, value, _):
            writes.append((address, size, value))

        for address in (interrupt, PLIC_CLAIM):
            rebuilt.cpu.hook_add(UC_HOOK_MEM_WRITE, record, begin=address, end=address + 3)
        for selector, (previous, consumer, busy) in itertools.product(
                range(2), ((31, 31, None), (31, 34, None), (1023, 2, None), (1023, 2, 0))):
            csr = TDMA + selector * 16 + 12
            busy_slot = ring + (selector * 1024 + (busy or 0)) * 32 + 4
            cursors = (GLOBAL + 0x26E8 + selector * 4, self.symbols['wifi_rx_tdma_reclaimed'] + selector * 4)
            for trace, cursor in zip((stock, rebuilt), cursors):
                trace.word(cursor, previous)
                trace.word(csr, consumer)
                trace.word(busy_slot, 0 if busy is not None else 0x80000000)
            assert stock.call(CODE + 0xA6FC, selector) == (0 if busy is None else 0xFFFFFFFF)
            rebuilt.word(interrupt, 1 << selector)
            rebuilt.word(PLIC_CLAIM, 96)
            writes.clear()
            assert rebuilt.call(self.symbols['npu_trap_dispatch'], 0x8000000B, FIXTURE, 0, 0) == FIXTURE
            assert writes == [(interrupt, 4, 1 << selector), (PLIC_CLAIM, 4, 96)]
            assert stock.cpu.mem_read(cursors[0], 4) == rebuilt.cpu.mem_read(cursors[1], 4) == struct.pack(
                '<I', consumer if busy is None else busy)

    def wifi_rx_tdma(self, selector, index, length, behavior):
        stock, rebuilt, bases = self.wifi_rx_rings(2, (1, 0), (768, 768), True)
        ring_base = self.wifi_rx_tdma_prepare(stock, rebuilt)
        old_id = 0 if selector else 768
        tdma_slot = ring_base + (1024 * selector + index) * 32
        tdma_csr = TDMA + 16 * selector
        work_band = 1 - selector if behavior == 'unbound_other_band' else selector
        work_slot = struct.unpack('<I', stock.cpu.mem_read(GLOBAL + (0x2F3C if work_band else 0x2DEC), 4))[0]
        source = COMMAND | ((HOST_RX_SOURCE + old_id * 2048) & 0x3FFFFFFF)
        header = 56
        busy = behavior in ('no_space', 'desc_busy')
        distance = 10 if behavior == 'no_space' else 11
        stock.word(GLOBAL + 0x26F4 + selector * 4, index)
        stock.word(GLOBAL + 0x2E94, 29)
        stock.cpu.mem_write(GLOBAL + 0x35C9, b'\x00')
        rebuilt.word(self.symbols['wifi_rx_tdma_next'] + selector * 4, index)
        logs = ([], [])

        def record_write(cpu, access, address, size, value, log):
            if not checked_bank_message(cpu, address, size, value):
                log.append((address, size, value))

        for trace, log in zip((stock, rebuilt), logs):
            trace.word(tdma_csr + 12, (index + distance) % 1024)
            trace.word(bases[selector] + 4, 0xC0000000 | length << 16)
            trace.cpu.mem_map(source & ~0xFFF, 0x1000)
            trace.cpu.mem_write(source, struct.pack('<H', length))
            trace.cpu.mem_write(source + 13, bytes([0x24 if work_band else 0x23]))
            if behavior == 'desc_busy':
                trace.word(tdma_slot + 4, 0)
            if behavior == 'host_full':
                trace.cpu.mem_write(work_slot + 10, b'\x03')
            for start, end in ((tdma_slot, tdma_slot + 31), (tdma_csr + 8, tdma_csr + 11),
                               (TDMA_DONE, TDMA_DONE + 3), (work_slot, work_slot + 15), (SRAM, SRAM + 5999)):
                trace.cpu.hook_add(UC_HOOK_MEM_WRITE, record_write, log, begin=start, end=end)

        submit = self.symbols['npu_wifi_rx_tdma_submit']
        complete = self.symbols['npu_wifi_rx_tdma_complete']
        release = self.symbols['npu_wifi_rx_return']
        enqueue = self.symbols['npu_wifi_rx_enqueue_host']
        assert rebuilt.call(self.symbols['npu_wifi_rx_take_single'], selector, FIXTURE) == 1
        if behavior == 'lock_retry':
            rebuilt.semaphore_granted = False
            assert rebuilt.call(submit, selector, FIXTURE, header) == 0xFFFFFFFE
            assert not logs[1]
            rebuilt.semaphore_granted = True
        assert rebuilt.call(submit, selector, FIXTURE, header) == (3 if busy else 1)
        stock.call(CODE + 0x5AE6, old_id, length, header, selector, 3)
        if busy:
            assert rebuilt.call(release, old_id) == 0
            assert logs[0] == logs[1] == [(SRAM, 2, old_id)], (selector, behavior, logs)
            return
        assert logs[0] == logs[1] == [(tdma_slot + 16, 4, 0x80000000 | old_id << 14),
                                     (tdma_slot + 8, 4, 0x80000000 | ((source + header + 2) & 0x3FFFFFFF)),
                                     (tdma_slot + 4, 4, max(60, length - header - 2)),
                                     (tdma_csr + 8, 4, (index + 1) % 1024)], (selector, behavior, logs)
        assert rebuilt.call(release, old_id) == 0xFFFFFFFF
        assert rebuilt.call(enqueue, selector, FIXTURE, 0, 0, 0) == (3 if behavior == 'host_full' else 0xFFFFFFFF)
        assert rebuilt.call(complete) == 0
        direct = behavior in ('released', 'lock_retry', 'invalid_fifo')
        for trace, log in zip((stock, rebuilt), logs):
            trace.word(TDMA_DONE - 4, 0x171234)
            trace.word(TDMA_DONE, old_id | (int(direct) << 16))
            trace.word(TDMA_DONE + 4, 1)
            log.clear()
        if behavior == 'invalid_fifo':
            for trace in (stock, rebuilt):
                trace.word(TDMA_DONE, 0x80000000 | old_id)
            stock.call(CODE + 0xA5AC)
            assert rebuilt.call(complete) == 0 and not logs[0] and not logs[1]
            return
        if behavior == 'lock_retry':
            rebuilt.semaphore_granted = False
            assert rebuilt.call(complete) == 0xFFFFFFFE and not logs[1]
            rebuilt.semaphore_granted = True
        stock.call(CODE + 0xA5AC)
        assert rebuilt.call(complete) == (2 if behavior == 'host_full' else 1)
        assert logs[0] == logs[1], (selector, behavior, logs)
        assert rebuilt.call(release, old_id) == 0xFFFFFFFF
        assert stock.cpu.mem_read(work_slot, 16) == rebuilt.cpu.mem_read(work_slot, 16)
        if behavior == 'lock_retry':
            rebuilt.word(TDMA_DONE, old_id | 0x10000)
            assert rebuilt.call(complete) == 2 and logs[1][-2:] == [(TDMA_DONE, 4, 0x40000000)] * 2

    def wifi_rx_count_reader(self, stock, rebuilt, selector):
        slot = (GLOBAL + (0x2AA0 if selector else 0x2A8C), self.symbols['wifi_stats_base'] + selector * 4)
        traces = (stock, rebuilt)
        bases = tuple(struct.unpack('<I', trace.cpu.mem_read(address, 4))[0] for trace, address in zip(traces, slot))
        assert bases[0] == bases[1] != 0
        wcid_writes = []

        def record_wcid(cpu, access, address, size, value, context):
            wcid_writes.append((context, cpu.reg_read(UC_RISCV_REG_PC), address, size, value))

        count = struct.unpack('<I', rebuilt.cpu.mem_read(self.symbols['sram_record_count'], 4))[0]
        records = dict(struct.iter_unpack('<H2xI', rebuilt.cpu.mem_read(self.symbols['sram_records'], count * 8)))
        for band, offset in enumerate((0x2A9C, 0x2A94)):
            address = struct.unpack('<I', stock.cpu.mem_read(GLOBAL + offset, 4))[0]
            assert address == records[20 - band]
            assert SRAM <= address <= SRAM + SRAM_SIZE - 1024
            for trace in traces:
                assert trace.cpu.mem_read(address, 1024) == bytes(1024)
                trace.cpu.hook_add(UC_HOOK_MEM_WRITE, record_wcid, (trace.stock, band),
                                   begin=address, end=address + 1023)
        for trace in traces:
            trace.cpu.mem_write(GLOBAL + 0x37C9, b'\x04')

        def compare(expected):
            assert not wcid_writes, wcid_writes
            for trace, base in zip(traces, bases):
                counters = tuple(struct.unpack('<I', trace.cpu.mem_read(base + offset, 4))[0]
                                 for offset in (52, 76, 84))
                assert counters == expected, (trace.stock, selector, counters, expected)
            self.wifi_statistics_reply(stock, rebuilt, selector)

        return compare

    def wifi_rx_route(self, selector, behavior, header_groups=0, rxtype=0, station_id=None, statistics_overflow=False,
                      ethernet=None, guard_to_host=False, fe_mac=None, minimum_frame=0):
        fast = not behavior.startswith('normal_') and behavior != 'ba_pending'
        limited = behavior == 'limited'
        disabled = behavior in ('disabled', 'host_full', 'release_retry')
        forced = behavior in ('forced', 'limited')
        stock, rebuilt, bases = self.wifi_rx_rings(2, (1, 0), (768, 768), True,
                                                  revision=0xF if disabled else 0x10, strap=int(disabled))
        ring_base = self.wifi_rx_tdma_prepare(stock, rebuilt)
        if fe_mac is not None:
            bank, high, low = fe_mac
            for trace in (stock, rebuilt):
                base = 0x1fb50030 + bank * 16
                trace.word(base, high)
                trace.word(base + 4, low)
                trace.word(base + 8, low)
        compare_counts = self.wifi_rx_count_reader(stock, rebuilt, selector)
        old_id = 0 if selector else 768
        length = 256
        source = COMMAND | ((HOST_RX_SOURCE + old_id * 2048) & 0x3FFFFFFF)
        work_slot = struct.unpack('<I', stock.cpu.mem_read(GLOBAL + (0x2F3C if selector else 0x2DEC), 4))[0]
        tdma_slot = ring_base + selector * TDMA_RINGS_BYTES // 2
        tdma_producer = TDMA + selector * 16 + 8
        route_state = FIXTURE + 8
        header = 40 + sum(size for index, size in enumerate((16, 8, 8, 72)) if header_groups & 1 << index)
        if ethernet is not None:
            length = header + 2 + len(ethernet)

        def control(header_word, function, *values):
            payload = struct.pack(f'<{2 + len(values)}I', header_word, function, *values)
            for trace in (stock, rebuilt):
                trace.cpu.mem_write(COMMAND, payload)
            assert stock.call(CODE + 0x2804, 0) == 1
            assert rebuilt.call(self.symbols['npu_mbox_dispatch_shared'], 0, len(payload), 0) == 1

        control(0x10, 9, 0xCAFE0000 | int(fast))
        control(0x11, 3, 0xCAFE0001)
        control(0x1F, 3, 0xCAFE0000 | (0 if disabled or behavior == 'force_last_zero' else 1))
        if disabled:
            control(0x11, 3, 0)
        assert stock.cpu.mem_read(GLOBAL + 0x2F20, 1) == bytes([not disabled])
        rebuilt_force = rebuilt.call(self.symbols['npu_wifi_state']) + 8
        assert rebuilt.cpu.mem_read(rebuilt_force, 4) == struct.pack('<I', not disabled)
        control(0x10, 12, int(forced or behavior == 'force_last_zero'))
        if limited or behavior == 'other_policy':
            control(0x10, 29, selector ^ (behavior == 'other_policy'), 0, 0x80000000)

        assert stock.cpu.mem_read(GLOBAL + 0x3668, 1) == bytes([fast])
        assert stock.cpu.mem_read(GLOBAL + 0x35A4, 1) == bytes([not disabled])
        assert stock.cpu.mem_read(GLOBAL + 0x2E7C, 1) == bytes([not disabled and behavior != 'force_last_zero'])
        assert stock.cpu.mem_read(GLOBAL + 0x2650 + selector * 64, 4) == struct.pack('<I', 0x80000000 if limited else 0)
        if behavior == 'other_policy':
            assert stock.cpu.mem_read(GLOBAL + 0x2650 + (1 - selector) * 64, 4) == struct.pack('<I', 0x80000000)
        stock.semaphore_indices += (21,)
        stock.word(GLOBAL + 0x3630, 21)
        stock.word(GLOBAL + 0x2E94, 29)
        stock.cpu.mem_write(GLOBAL + 0x35C9, b'\x00')
        rxd1 = 0 if behavior.removeprefix('normal_') == 'untranslated' else 1 << 14
        rxd1 |= sum(1 << bit for index, bit in enumerate((11, 12, 13, 15)) if header_groups & 1 << index)
        wcid = station_id if station_id is not None else (0 if behavior == 'normal_no_wcid' else (151 if selector else 150))
        tid = 4 if not fast else 0
        rxd1 |= wcid
        errors = {'rxd_error_25': 1 << 25, 'rxd_error_28': 1 << 28, 'rxd_error_29': 1 << 29}
        error = errors.get(behavior.removeprefix('normal_'), 0)
        rxd2 = (tid << 16) | error | rxtype
        if statistics_overflow:
            self.wifi_statistics_seed(stock, rebuilt)
        logs = ([], [])

        def record_write(cpu, access, address, size, value, log):
            if not checked_bank_message(cpu, address, size, value):
                log.append((address, size, value))

        for trace, log in zip((stock, rebuilt), logs):
            trace.cpu.mem_map(source & ~0xFFF, 0x1000)
            trace.cpu.mem_write(source, struct.pack('<5I', length, rxd1, rxd2, 0, 2))
            trace.cpu.mem_write(source + 24, struct.pack('<H6xH', 8 if behavior == 'normal_nondat' else 0x88, 0xFFF0))
            if ethernet is not None:
                trace.cpu.mem_write(source + header + 2, ethernet)
            else:
                trace.cpu.mem_write(source + header + 14, b'\x08\x00\x45\x00')
            trace.word(bases[selector] + 4, 0xC0000000 | length << 16)
            trace.word(tdma_producer + 4, 10 if behavior == 'tdma_full' else 11)
            if behavior in ('host_full', 'release_retry'):
                trace.cpu.mem_write(work_slot + 10, b'\x03')
            for start, end in ((tdma_slot, tdma_slot + 31), (tdma_producer, tdma_producer + 3),
                               (work_slot, work_slot + 15), (SRAM, SRAM + 5999)):
                trace.cpu.hook_add(UC_HOOK_MEM_WRITE, record_write, log, begin=start, end=end)

        route = self.symbols['npu_wifi_rx_route_single']
        release = self.symbols['npu_wifi_rx_return']
        assert rebuilt.call(self.symbols['npu_wifi_rx_take_single'], selector, FIXTURE) == 1
        if behavior == 'ba_pending':
            rebuilt.semaphore_indices += (21,)
            stock_meta = FIXTURE + 0x20
            assert stock.call(CODE + 0x63EE, old_id, stock_meta, length, selector) == 0
            expected = (0xFFF, header, wcid, tid, 2, 0)
            stock_header, stock_tid, stock_wcid = stock.cpu.mem_read(stock_meta + 16, 3)
            stock_sequence = struct.unpack('<H', stock.cpu.mem_read(stock_meta + 24, 2))[0]
            stock_aggregation = stock.cpu.mem_read(stock_meta + 28, 1)[0]
            assert (stock_sequence, stock_header, stock_wcid, stock_tid, stock_aggregation, 0) == expected
            station_band = int(wcid <= 150)
            station_base = struct.unpack('<I', rebuilt.cpu.mem_read(self.symbols['wifi_rx_station'] + 4 * station_band, 4))[0]
            ba = station_base + (8 * ((wcid - 1) % 150) + tid) * 28
            rebuilt.cpu.mem_write(ba + 0x18, b'\x04')
            assert rebuilt.call(route, selector, FIXTURE, route_state) == 5
            assert struct.unpack('<H5B', rebuilt.cpu.mem_read(route_state, 7)) == expected
            compare_counts((0, 0, 1))
            assert not logs[1]
            assert rebuilt.call(release, old_id) == 0
            return

        stock.call(CODE + (0x7D40 if selector else 0x7A56), step_limit=100000)
        if behavior == 'release_retry':
            rebuilt.blocked_semaphores.add(28)
            assert rebuilt.call(route, selector, FIXTURE, route_state) == 0xFFFFFFFE and not logs[1]
            rebuilt.blocked_semaphores.clear()
            rebuilt.cpu.mem_write(work_slot + 10, b'\x00')
        dropped = behavior in ('host_full', 'release_retry', 'normal_no_wcid') or behavior == 'tdma_full' and not guard_to_host
        dropped |= not fast and wcid == 0 and behavior not in ('normal_untranslated', 'normal_nondat') and not error
        assert rebuilt.call(route, selector, FIXTURE, route_state) == (2 if dropped else 1)
        hardware = behavior in ('tdma', 'tdma_full', 'force_last_zero', 'other_policy') or behavior == 'forced' and selector == 1
        hardware &= not guard_to_host
        parsed = not fast and not error and behavior != 'normal_nondat'
        compare_counts((0, int(bool(error)), int(parsed) + int(hardware)))
        assert logs[0] == logs[1], (selector, behavior, header_groups, logs)
        assert rebuilt.call(release, old_id) == 0xFFFFFFFF
        if hardware and not dropped:
            assert rebuilt.cpu.mem_read(tdma_slot + 4, 4) == struct.pack('<I', max(minimum_frame, length - header - 2))
        elif not dropped:
            assert rebuilt.cpu.mem_read(work_slot + 10, 3) == bytes([3, 0, limited])

    def wifi_rx_ba(self, selector, initial, steps, bridge=False, station_id=None, expected_counts=None, ethernet=None):
        stock, rebuilt, bases = self.wifi_rx_rings(2, (1, 0), (768, 768), True,
                                                  revision=0x10 if bridge else 0xF, strap=int(not bridge))
        if bridge:
            tdma_ring = self.wifi_rx_tdma_prepare(stock, rebuilt) + selector * TDMA_RINGS_BYTES // 2
            tdma_csr = TDMA + selector * 16
        if expected_counts is not None:
            compare_counts = self.wifi_rx_count_reader(stock, rebuilt, selector)
        ba_nodes = 0x52980000
        for offset, value in ((0x3630, 21), (0x3648, 22), (0x363C, 24), (0x2E94, 29)):
            stock.word(GLOBAL + offset, value)
        stock.cpu.mem_write(GLOBAL + 0x37CD, b'\x01')
        stock.semaphore_indices += (21, 22, 24, 25)
        rebuilt.semaphore_indices += (21,)
        wcid, tid = station_id or (150 if selector else 151), 4
        bank = int(wcid <= 150)
        entry = (8 * ((wcid - 1) % 150)) * 28
        station = struct.unpack('<I', stock.cpu.mem_read(GLOBAL + (0x3670 if bank else 0x3588), 4))[0]
        rebuilt_station = struct.unpack('<I', rebuilt.cpu.mem_read(self.symbols['wifi_rx_station'] + 4 * bank, 4))[0]
        work = struct.unpack('<I', stock.cpu.mem_read(GLOBAL + (0x2F3C if selector else 0x2DEC), 4))[0]
        entries = (station + entry, rebuilt_station + entry)
        traces = (stock, rebuilt)
        logs = ([], [])
        first_id = 0 if selector else 768
        source_base = COMMAND | ((HOST_RX_SOURCE + first_id * 2048) & 0x3FFFFFFF)
        source_size = (len(steps) * 2048 + 0xFFF) & ~0xFFF
        interrupt_after = 0

        def record(cpu, access, address, size, value, log):
            nonlocal interrupt_after
            if not checked_bank_message(cpu, address, size, value):
                log.append((address, size, value))
            if (interrupt_after and log is logs[1] and work <= address < work + 16 * (128 << selector)
                    and (address - work) % 16 == 10 and value == 3):
                interrupt_after -= 1
                if interrupt_after == 0:
                    rebuilt.blocked_semaphores.add(29)

        for trace, log in zip(traces, logs):
            trace.cpu.mem_map(source_base, source_size)
            trace.cpu.mem_map(ba_nodes, 0x80000)
            for start, end in ((work, work + 16 * (128 << selector) - 1), (SRAM, SRAM + 5999)):
                trace.cpu.hook_add(UC_HOOK_MEM_WRITE, record, log, begin=start, end=end)
            if bridge:
                trace.word(tdma_csr + 12, len(steps) + 11)
                for start, end in ((tdma_ring, tdma_ring + 32 * len(steps) - 1), (tdma_csr + 8, tdma_csr + 11)):
                    trace.cpu.hook_add(UC_HOOK_MEM_WRITE, record, log, begin=start, end=end)

        def state(trace, ba):
            data = trace.cpu.mem_read(ba, 28)
            node = struct.unpack_from('<I', data)[0]
            count = struct.unpack_from('<H', data, 8)[0]
            pending = []
            while node and len(pending) <= count:
                if trace.stock:
                    block = trace.cpu.mem_read(node, 36)
                    packet_id, sequence, time = struct.unpack_from('<H2xH6xI', block, 20)
                    node, subframe = struct.unpack_from('<II', block)
                    child_ids = []
                    while subframe and len(child_ids) < 32:
                        child = trace.cpu.mem_read(subframe, 36)
                        child_ids.append(struct.unpack_from('<H', child, 20)[0])
                        subframe = struct.unpack_from('<I', child)[0]
                else:
                    block = trace.cpu.mem_read(ba_nodes + 36 * (node - 1), 36)
                    packet_id = node - 1
                    node, subframe, sequence, time = struct.unpack('<H2xH18xH6xI', block)
                    child_ids = []
                    while subframe and len(child_ids) < 32:
                        child_ids.append(subframe - 1)
                        subframe = struct.unpack('<H', trace.cpu.mem_read(ba_nodes + 36 * (subframe - 1) + 4, 2))[0]
                assert subframe == 0, (selector, packet_id, child_ids)
                pending.append((packet_id, sequence, time, child_ids))
            assert node == 0 and len(pending) == count, (selector, pending, count, node)
            return struct.unpack_from('<HHH2xBB', data, 16), pending

        def compare(step, all_tids=False):
            tids = range(8) if all_tids else (tid,)
            states = tuple([state(trace, ba + 28 * current_tid) for current_tid in tids]
                           for trace, ba in zip(traces, entries))
            assert states[0] == states[1], (selector, initial, step, states)
            assert logs[0] == logs[1], (selector, initial, step, logs)
            for log in logs:
                log.clear()
            if not isinstance(step, tuple) or step[0] != 'retry':
                try:
                    self.wifi_statistics_reply(stock, rebuilt, selector)
                except AssertionError as error:
                    raise AssertionError((selector, initial, step, error)) from error

        def control(function, value, step, fail_lock=False):
            if function in (4, 16):
                value |= tid | wcid << 3
            payload = struct.pack('<3I', 0x10 | selector, function, value)
            if fail_lock:
                rebuilt.cpu.mem_write(COMMAND, payload)
                rebuilt.blocked_semaphores.add(21)
                assert rebuilt.call(self.symbols['npu_mbox_dispatch_shared'], 0, len(payload), 0) == 0
                rebuilt.blocked_semaphores.remove(21)
                compare(('retry', step), all_tids=function == 6)
            for trace in traces:
                trace.cpu.mem_write(COMMAND, payload)
            assert stock.call(CODE + 0x2804, 0, step_limit=100000) == 1
            assert rebuilt.call(self.symbols['npu_mbox_dispatch_shared'], 0, len(payload), 0, step_limit=100000) == 1
            compare(step, all_tids=function == 6)

        control(7, ba_nodes, ('storage', ba_nodes))
        window, last = initial
        control(4, window << 11 | last << 20, initial)
        index = 0
        now = 0
        for step in steps:
            retry_flush = isinstance(step, tuple) and step[0] in ('flush_retry', 'subframe_retry')
            amsdu = isinstance(step, tuple) and step[0] == 'amsdu'
            starve = isinstance(step, tuple) and step[0] == 'starve'
            scheduled = isinstance(step, tuple) and step[0] in ('rx', 'rx_retry')
            if isinstance(step, tuple) and not (retry_flush or amsdu or starve or scheduled):
                operation, value = step
                if operation == 'bar':
                    control(16, value << 11, step)
                elif operation == 'bar_retry':
                    control(16, value << 11, step, fail_lock=True)
                elif operation == 'tid':
                    tid = value
                elif operation == 'delete':
                    control(6, value, step, fail_lock=value != 0)
                elif operation == 'host_full':
                    for trace in traces:
                        trace.cpu.mem_write(work + value * 16 + 10, b'\x03')
                elif operation in ('clock', 'scan', 'scan_hold', 'service'):
                    now = value
                    stock.word(GLOBAL + 0x2A38, now)
                    rebuilt.call(self.symbols['npu_wifi_rx_ba_clock'], now)
                    if operation == 'service':
                        stock.call(CODE + (0x7D40 if selector else 0x7A56), step_limit=200000)
                        assert rebuilt.call(self.symbols['npu_wifi_rx_service'], selector, step_limit=200000) == 0
                        compare(step)
                    elif operation != 'clock':
                        if operation == 'scan':
                            stock.call(CODE + 0x699E, selector, step_limit=200000)
                        assert rebuilt.call(self.symbols['npu_wifi_rx_ba_scan'], selector, step_limit=200000) == int(operation == 'scan')
                        compare(step)
                elif operation in ('timeout_one', 'timeout_all'):
                    flush_one = operation == 'timeout_one'
                    control(10 if flush_one else 11, value, step)
                    threshold = struct.pack('<H', value & 0xFFFF)
                    assert stock.cpu.mem_read(GLOBAL + (0xB3C if flush_one else 0xB3A), 2) == threshold
                    assert rebuilt.cpu.mem_read(self.symbols['wifi_rx_ba_flush_one' if flush_one else 'wifi_rx_ba_flush_all'], 2) == threshold
                elif operation == 'storage_busy':
                    payload = struct.pack('<3I', 0x10 | selector, 7, value)
                    rebuilt.cpu.mem_write(COMMAND, payload)
                    assert rebuilt.call(self.symbols['npu_mbox_dispatch_shared'], 0, len(payload), 0) == 0
                    compare(step)
                else:
                    control(4, operation << 11 | value << 20, step)
                continue
            length = 256 if ethernet is None else 42 + len(ethernet)
            sequence = step[1] if retry_flush or amsdu or starve or scheduled else step
            aggregation = step[2] if amsdu else 0
            source = source_base + index * 2048
            descriptor = bases[selector] + index * 16
            for trace in traces:
                trace.cpu.mem_write(source, struct.pack('<5I', length, (1 << 14) | wcid, tid << 16, 0, aggregation))
                trace.cpu.mem_write(source + 24, struct.pack('<H6xH', 0x88, sequence << 4))
                if ethernet is not None:
                    trace.cpu.mem_write(source + 42, ethernet)
                else:
                    trace.cpu.mem_write(source + 54, b'\x08\x00\x45\x00')
                trace.word(descriptor + 4, 0xC0000000 | length << 16)
            if not scheduled:
                stock.word(GLOBAL + (0x2DE8 if selector else 0x3740), now)
            take = self.symbols['npu_wifi_rx_take_single']
            if scheduled:
                service = self.symbols['npu_wifi_rx_service']
                if step[0] == 'rx_retry':
                    rebuilt.blocked_semaphores.add(21)
                    assert rebuilt.call(service, selector) == 0xFFFFFFFE
                    assert rebuilt.cpu.mem_read(descriptor + 6, 2) == struct.pack('<H', 0x4000 | 1660)
                    assert rebuilt.call(service, selector) == 0xFFFFFFFE
                    rebuilt.blocked_semaphores.remove(21)
                    if expected_counts is not None:
                        rebuilt.blocked_semaphores.add(28)
                        assert rebuilt.call(service, selector) == 0xFFFFFFFE
                        statistics = tuple(bytes(rebuilt.cpu.mem_read(self.symbols[name], size))
                                           for name, size in (('wifi_rx_statistics_channels', 512),
                                                              ('wifi_rx_statistics_flags', 32),
                                                              ('wifi_rx_statistics_totals', 32),
                                                              ('wifi_rx_statistics_lanes', 4096)))
                        for _ in range(3):
                            assert rebuilt.call(service, selector) == 0xFFFFFFFE
                            assert statistics == tuple(bytes(rebuilt.cpu.mem_read(self.symbols[name], size))
                                                       for name, size in (('wifi_rx_statistics_channels', 512),
                                                                          ('wifi_rx_statistics_flags', 32),
                                                                          ('wifi_rx_statistics_totals', 32),
                                                                          ('wifi_rx_statistics_lanes', 4096)))
                        rebuilt.blocked_semaphores.remove(28)
                    compare(('retry', step))
                stock.call(CODE + (0x7D40 if selector else 0x7A56), step_limit=200000)
                assert rebuilt.call(service, selector, step_limit=200000) == 1
                assert stock.cpu.mem_read(descriptor, 16) == rebuilt.cpu.mem_read(descriptor, 16)
                compare(step)
                index += 1
                continue
            if starve:
                pool_indices = ((GLOBAL + 0x2A80, GLOBAL + 0x2A68),
                                (self.symbols['wifi_pool_read'], self.symbols['wifi_pool_write']))
                for trace, (read, write) in zip(traces, pool_indices):
                    current = struct.unpack('<H', trace.cpu.mem_read(read, 2))[0]
                    trace.cpu.mem_write(write, struct.pack('<H', (current + 1) % 3000))
                ready = rebuilt.cpu.mem_read(descriptor, 16)
                rebuilt.blocked_semaphores.add(21)
                assert rebuilt.call(take, selector, FIXTURE, step_limit=200000) == 0xFFFFFFFE
                assert rebuilt.cpu.mem_read(descriptor, 16) == ready
                rebuilt.blocked_semaphores.remove(21)
                compare(('retry', step))
                stock.call(CODE + (0x7D40 if selector else 0x7A56), step_limit=200000)
                assert rebuilt.call(take, selector, FIXTURE, step_limit=200000) == 2
                assert stock.cpu.mem_read(descriptor, 16) == rebuilt.cpu.mem_read(descriptor, 16)
                compare(step)
                index += 1
                continue
            stock.call(CODE + (0x7D40 if selector else 0x7A56), step_limit=100000)
            assert rebuilt.call(take, selector, FIXTURE) == 1
            interrupt_after = (2 if step[0] == 'subframe_retry' else 1) if retry_flush else 0
            assert rebuilt.call(self.symbols['npu_wifi_rx_route_single'], selector, FIXTURE, FIXTURE + 8) in (1, 2)
            if retry_flush:
                pending = state(rebuilt, entries[1] + tid * 28)[1]
                assert pending and pending[0][1] == (sequence + 1) % 4096 and 29 in rebuilt.blocked_semaphores
                rebuilt.blocked_semaphores.remove(29)
                now = (now + 10) & 0xFFFFFFFF
                stock.word(GLOBAL + 0x2A38, now)
                stock.call(CODE + 0x699E, selector, step_limit=200000)
                rebuilt.call(self.symbols['npu_wifi_rx_ba_clock'], now)
                assert rebuilt.call(self.symbols['npu_wifi_rx_ba_scan'], selector, step_limit=200000) == 1
            compare(step)
            index += 1

        if expected_counts is not None:
            compare_counts(expected_counts)

    def wifi_rx_chain(self, selector, wrapped, lengths, mode='normal', retry=None):
        stock, rebuilt, bases = self.wifi_rx_rings(2, (1, 0), (768, 768), True)
        if retry is not None:
            path, limit, recover_at = retry
            fields = (GLOBAL + 0x2e9c, self.symbols['wifi_rx_error_retries'])
            for trace, address, irq in zip((stock, rebuilt), fields, (CODE + 0x2a3c, self.symbols['npu_mailbox_interrupt'])):
                assert trace.cpu.mem_read(address, 2) == b'\x03\x00'
                if limit is not None:
                    message = struct.pack('<III', 0x10 | (selector ^ 1), 15, 0xa5a50000 | limit)
                    trace.cpu.mem_write(COMMAND, message)
                    trace.registers[trace.slot + 4] = len(message)
                    trace.registers[trace.slot + 12] = 1
                    trace.mmio.clear()
                    trace.outbound_reads = 0
                    trace.call(irq, 8)
                    assert trace.cpu.mem_read(address, 2) == struct.pack('<H', limit)
                    assert trace.cpu.mem_read(COMMAND, len(message)) == message
            if limit is not None:
                assert stock.mmio == rebuilt.mmio

        def delay(trace, address, size, busy, ready, release=None):
            release = recover_at if release is None else release
            trace.cpu.mem_write(address, busy.to_bytes(size, 'little'))
            reads = []

            def observe(cpu, access, seen, width, value, context):
                if release is None or len(reads) < release:
                    reads.append(seen)
                    if len(reads) == release:
                        cpu.mem_write(address, ready.to_bytes(size, 'little'))

            handle = trace.cpu.hook_add(UC_HOOK_MEM_READ, observe, begin=address, end=address)
            return reads, handle
        merge = sum(lengths) <= 1660
        count = len(lengths)
        rx_index = 767 if wrapped else 11
        work_count = 256 if merge and selector else 128
        work_index = work_count - 1 if wrapped else 4
        host_index = 511 if wrapped else 5
        rx_indices = [(rx_index + index) % 768 for index in range(count)]
        old_ids = [(0 if selector else 768) + index for index in rx_indices]
        cpu_source = COMMAND | (HOST_RX_SOURCE & 0x3FFFFFFF)
        payloads = [bytes((offset + index * 19) & 0xFF for offset in range(length))
                    for index, length in enumerate(lengths)]
        next_rx = (rx_index + count) % 768
        work_entries = 1 if merge else count
        descriptors = [bases[selector] + index * 16 for index in rx_indices]
        csr = PCIE_RX_CSR[selector] + 8
        work_global = (0x2DEC, 0x2F3C)[selector] if merge else (0x367C, 0x3684)[selector]
        work_base = struct.unpack('<I', stock.cpu.mem_read(GLOBAL + work_global, 4))[0]
        work_size = 16 if merge else 12
        work_slots = [work_base + ((work_index + index) % work_count) * work_size for index in range(work_entries)]
        producer_addr = GLOBAL + ((0x35A6, 0x2DF2) if merge else (0x2F70, 0x2DF0))[selector]
        consumer_addr = GLOBAL + ((0x2F48, 0x359C) if merge else (0x2F2C, 0x2E9E))[selector]
        host_ring = COMMAND | (HOST_RX_RING_BASES[selector] & 0x3FFFFFFF)
        host_slots = [host_ring + ((host_index + index) % 512) * 24 for index in range(work_entries)]
        host_producer = HOST_RX + 0x188 + selector * 16
        stock_cursor = GLOBAL + (0x2F30, 0x2DE0)[selector]
        rebuilt_cursor = self.symbols['wifi_rx_cursors'] + selector * 20
        rebuilt_work = (self.symbols['wifi_rx_direct'] + selector * 16 if merge else
                        self.symbols['wifi_rx_fragments'] + selector * 24)
        stock.word(GLOBAL + 0x2E94, 29)
        stock.word(stock_cursor, rx_index)
        stock.cpu.mem_write(GLOBAL + 0x35C9, b'\x00')
        stock.cpu.mem_write(GLOBAL + 0x3668, b'\x01')
        stock.cpu.mem_write(GLOBAL + 0x37CA, b'\x7f')
        stock.cpu.mem_write(producer_addr, struct.pack('<H', work_index))
        stock.cpu.mem_write(consumer_addr, struct.pack('<H', work_index))
        rebuilt.cpu.mem_write(rebuilt_cursor + 8, struct.pack('<II', rx_index, 127))
        rebuilt.cpu.mem_write(rebuilt_work + 4, struct.pack('<II', work_index, work_index))

        def record_write(cpu, access, address, size, value, log):
            if not checked_bank_message(cpu, address, size, value):
                log.append((address, size, value))

        logs = ([], [])
        runtime = mode == 'runtime'
        pressure = mode in ('pool_empty', 'pool_short', 'late_work_busy', 'first_work_busy', 'both_empty')
        start_read = 2999 if mode in ('pool_empty', 'both_empty') else 2998 if mode == 'pool_short' else 1536
        visits = []
        if pressure:
            def visit(cpu, address, size, context):
                visits.append(address)

            for trace, address in ((stock, CODE + 0x6AA2), (rebuilt, self.symbols['wifi_rx_ba_service'])):
                trace.cpu.hook_add(UC_HOOK_CODE, visit, begin=address, end=address)
            rebuilt.word(self.symbols['wifi_rx_ba_pending'], 1)
            for trace in (stock, rebuilt):
                trace.cpu.mem_write(GLOBAL + 0x37C9, b'\x04')
        if runtime and selector == 0:
            rebuilt.word(self.symbols['wifi_rx_rings'] + 1540, 0)
        for trace, log in zip((stock, rebuilt), logs):
            self.map_host_rx_rings(trace)
            trace.word(host_producer, host_index)
            for index, slot in enumerate(host_slots):
                trace.word(slot + 12, HOST_RX_DESTINATION + index * 2048)
            if mode == 'late_host_busy':
                trace.word(host_ring + ((host_index + work_entries + 1) % 512) * 24, 1)
            if mode in ('late_work_busy', 'first_work_busy', 'both_empty'):
                slot = work_slots[-1 if mode == 'late_work_busy' else 0]
                trace.cpu.mem_write(slot + (10 if merge else 8), b'\x01')
            if pressure:
                if trace.stock:
                    trace.cpu.mem_write(GLOBAL + 0x2A80, struct.pack('<H', start_read))
                else:
                    trace.word(self.symbols['wifi_pool_read'], start_read)
            cpu_addresses = [cpu_source + index * 2048 for index in old_ids + [1536]]
            for address in set(address & ~0xFFF for address in cpu_addresses):
                trace.cpu.mem_map(address, 0x1000)
            for index, (descriptor, length) in enumerate(zip(descriptors, lengths)):
                control = 0x40000000 if index + 1 == count else 0
                if mode != 'incomplete' or index + 1 != count:
                    control |= 0x80000000
                trace.word(descriptor + 4, control | length << 16 | 0xBEEF)
                trace.cpu.mem_write(cpu_addresses[index], payloads[index])
            self.host_rx_dma_fixture(trace, log, None, shared_source=True, destination_size=0x4000,
                                     stall_on=2 if mode == 'late_dma_stall' else 0)
            spans = [(address, address + 15) for address in descriptors]
            spans += [(address, address + work_size - 1) for address in work_slots]
            spans += [(address, address + 23) for address in host_slots]
            spans += [(csr, csr + 3), (host_producer, host_producer + 3), (SRAM, SRAM + 5999)]
            if selector == 0:
                addr = struct.unpack('<I', stock.cpu.mem_read(GLOBAL + 0x3680, 4))[0]
                spans.append((addr, addr + 1535))
            for start, end in spans:
                trace.cpu.hook_add(UC_HOOK_MEM_WRITE, record_write, log, begin=start, end=end)

        process = self.symbols['npu_wifi_rx_process_chain']
        drain = self.symbols['npu_wifi_rx_drain_host' if merge else 'npu_wifi_rx_drain_chain_host']
        if retry is not None and path == 'producer':
            delays = [delay(trace, work_slots[-1] + 8, 1, 1, 0) for trace in (stock, rebuilt)]
        if pressure or mode in ('normal', 'runtime', 'incomplete'):
            stock.call(CODE + (0x7A56 if selector == 0 else 0x7D40), step_limit=100000)
        if runtime:
            rebuilt.hart = 1
            rebuilt.call(self.symbols['npu_wifi_runtime_step'], 1, step_limit=100000)
            result = 1
        else:
            result = rebuilt.call(process, selector, step_limit=100000)
        if retry is not None and path == 'producer':
            for trace, (reads, handle) in zip((stock, rebuilt), delays):
                trace.cpu.hook_del(handle)
                assert len(reads) == (1 + (limit & 255) if recover_at is None else recover_at), (limit, len(reads))
            if recover_at is None:
                assert result == 2
                assert stock.cpu.mem_read(producer_addr, 2) == struct.pack('<H', (work_index + count - 1) % work_count)
                assert rebuilt.cpu.mem_read(rebuilt_work + 4, 4) == struct.pack('<I', work_index)
                return
        if mode == 'incomplete':
            assert result == 0 and logs[0] == logs[1] == []
            return
        if pressure:
            assert result == 2 and not visits
            assert rebuilt.cpu.mem_read(rebuilt_cursor + 8, 4) == struct.pack('<I', next_rx)
            assert rebuilt.cpu.mem_read(rebuilt_work + 4, 4) == struct.pack('<I', work_index)
            returned = int(merge and mode in ('late_work_busy', 'first_work_busy'))
            assert rebuilt.cpu.mem_read(self.symbols['wifi_pool_read'], 4) == struct.pack('<I', start_read + returned)
            assert rebuilt.cpu.mem_read(self.symbols['wifi_pool_write'], 4) == struct.pack('<I', returned)
            expected_writes = [(address + 6, 2, (0x4000 if index + 1 == count else 0) | 1660)
                               for index, address in enumerate(descriptors)]
            if returned:
                expected_writes.append((SRAM, 2, start_read))
            expected_writes.append((csr, 4, (next_rx - 1) % 768))
            assert logs[1] == expected_writes, (mode, logs[1], expected_writes)
            busy = count if mode == 'first_work_busy' else 1 if mode == 'late_work_busy' else 0
            empty = mode in ('pool_empty', 'pool_short', 'both_empty')
            offsets = (0, 16, 116, 120, 124, 128, 132)
            expected = (int(merge and empty), 0, 1, int(not merge), 0 if merge else busy,
                        int(merge), int(not merge and empty))
            for trace, slot in ((stock, GLOBAL + (0x2AA0 if selector else 0x2A8C)),
                                (rebuilt, self.symbols['wifi_stats_base'] + selector * 4)):
                counter_base = struct.unpack('<I', trace.cpu.mem_read(slot, 4))[0]
                actual = tuple(struct.unpack('<I', trace.cpu.mem_read(counter_base + offset, 4))[0] for offset in offsets)
                assert actual == expected, (trace.stock, mode, selector, lengths, actual, expected)
            if returned:
                assert logs[0] == logs[1]
            published = 0 if merge else {'late_work_busy': count - 1, 'pool_short': 1}.get(mode, 0)
            consumed = published + int(mode in ('late_work_busy', 'first_work_busy'))
            assert stock.cpu.mem_read(stock_cursor, 4) == struct.pack('<I', next_rx)
            assert stock.cpu.mem_read(producer_addr, 2) == struct.pack('<H', (work_index + published) % work_count)
            assert stock.cpu.mem_read(GLOBAL + 0x2A80, 2) == struct.pack('<H', start_read + consumed)
            assert stock.cpu.mem_read(GLOBAL + 0x2A68, 2) == struct.pack('<H', returned)
            return
        assert result == 1
        if mode in ('normal', 'runtime'):
            assert logs[0] == logs[1], (selector, wrapped, lengths, logs)
            assert stock.cpu.mem_read(stock_cursor, 4) == rebuilt.cpu.mem_read(rebuilt_cursor + 8, 4)
            assert stock.cpu.mem_read(producer_addr, 2) == struct.pack('<H', (work_index + work_entries) % work_count)
        assert rebuilt.cpu.mem_read(rebuilt_work + 4, 4) == struct.pack('<I', (work_index + work_entries) % work_count)
        for log in logs:
            log.clear()

        if retry is not None and path in ('scan', 'scan_shared', 'scan_max', 'host', 'submit'):
            if path in ('scan', 'scan_shared', 'scan_max'):
                address = work_slots[1] + 8
                valid = stock.cpu.mem_read(address, 1)[0]
                delays = [delay(trace, address, 1, valid & ~1, valid) for trace in (stock, rebuilt)]
                if path == 'scan_shared':
                    second = work_slots[2] + 8
                    last_flags = stock.cpu.mem_read(second, 1)[0]
                    second_delays = [delay(trace, second, 1, last_flags & ~1, last_flags, 3)
                                     for trace in (stock, rebuilt)]
            else:
                address = host_ring + ((host_index + 2) % 512) * 24
                delays = [delay(stock, address, 4, 1, 0)]
                if path == 'submit':
                    def inject(cpu, seen, size, context):
                        if len(delays) == 1:
                            delays.append(delay(rebuilt, address, 4, 1, 0))

                    submit = self.symbols['npu_wifi_host_rx_submit_retries']
                    rebuilt.cpu.hook_add(UC_HOOK_CODE, inject, begin=submit, end=submit)
                else:
                    delays.append(delay(rebuilt, address, 4, 1, 0))
        if mode == 'chain_release_retry':
            rebuilt.blocked_semaphores.add(28)

        if mode in ('normal', 'runtime') and not (retry and path == 'scan_max'):
            stock.call(CODE + 0x9D6A)
            descriptor_scratch = STACK - (0x98 if merge else 0xB8)
            stock.cpu.mem_write(descriptor_scratch, bytes(8))
            stock.call(CODE + (0x4E7A if merge else 0x50D0), selector, step_limit=100000)
        if runtime:
            rebuilt.hart = 3
            rebuilt.call(self.symbols['npu_wifi_runtime_step'], 3, step_limit=200000)
            status = 1
        else:
            status = rebuilt.call(drain, selector, step_limit=2000000 if retry and path == 'scan_max' else 200000)
        if retry is not None and path == 'scan_max':
            assert status == 0 and len(delays[1][0]) == 65536
            assert not logs[1] and rebuilt.cpu.mem_read(work_slots[0] + 8, 1)[0] & 1
            return
        if retry is not None and path in ('scan', 'scan_shared', 'host', 'submit'):
            assert len(delays) == 2
            for trace, (reads, handle) in zip((stock, rebuilt), delays):
                trace.cpu.hook_del(handle)
                expected = 1 + limit if recover_at is None else recover_at
                if trace.stock and path in ('host', 'submit') and recover_at is None:
                    expected *= count
                assert len(reads) == expected, (path, trace.stock, limit, len(reads))
            if path == 'scan_shared':
                for trace, (reads, handle) in zip((stock, rebuilt), second_delays):
                    trace.cpu.hook_del(handle)
                    assert len(reads) == min(3, limit)
                if limit == 2:
                    assert status == 0 and not logs[1]
                    return
            if recover_at is None:
                if path == 'scan':
                    assert status == 0 and rebuilt.cpu.mem_read(work_slots[0] + 8, 1)[0] & 1
                    assert rebuilt.cpu.mem_read(self.symbols['wifi_pool_write'], 4) == bytes(4)
                else:
                    assert status == 2 and rebuilt.cpu.mem_read(self.symbols['wifi_pool_write'], 4) == struct.pack('<I', count)
                assert rebuilt.cpu.mem_read(host_producer, 4) == struct.pack('<I', host_index)
                return
        if mode == 'late_dma_stall':
            assert status == 4 and rebuilt.call(drain, selector) == 4
            assert rebuilt.cpu.mem_read(host_producer, 4) == struct.pack('<I', (host_index + 1) % 512)
            assert rebuilt.cpu.mem_read(self.symbols['wifi_pool_write'], 4) == struct.pack('<I', 1)
            assert rebuilt.cpu.mem_read(work_slots[1] + 8, 1)[0] & 1
            return
        if mode == 'chain_release_retry':
            assert status == 0xfffffffe
            first_log = list(logs[1])
            assert rebuilt.call(drain, selector) == 0xfffffffe and logs[1] == first_log
            assert rebuilt.cpu.mem_read(host_producer, 4) == struct.pack('<I', (host_index + 1) % 512)
            assert rebuilt.cpu.mem_read(self.symbols['wifi_pool_write'], 4) == bytes(4)
            rebuilt.blocked_semaphores.remove(28)
            assert rebuilt.call(drain, selector, step_limit=100000) == 1
            assert rebuilt.call(drain, selector) == 0
            assert rebuilt.cpu.mem_read(host_producer, 4) == struct.pack('<I', (host_index + count) % 512)
            assert rebuilt.cpu.mem_read(SRAM, count * 2) == struct.pack(f'<{count}H', *old_ids)
            starts = [entry for entry in logs[1] if entry[0] == HOST_RX_DMA + 0x38]
            assert len(starts) == count
            return
        if mode == 'late_host_busy':
            assert status == 2 and rebuilt.call(drain, selector) == 0
            assert not any(HOST_RX_DMA <= address < HOST_RX_DMA + 0x1000 for address, _, _ in logs[1])
            assert rebuilt.cpu.mem_read(host_producer, 4) == struct.pack('<I', host_index)
            assert rebuilt.cpu.mem_read(SRAM, count * 2) == struct.pack(f'<{count}H', *old_ids)
            assert rebuilt.cpu.mem_read(self.symbols['wifi_pool_write'], 4) == struct.pack('<I', count)
            return
        assert status == 1 and rebuilt.call(drain, selector) == 0
        assert logs[0] == logs[1], (selector, wrapped, lengths, logs)
        assert stock.cpu.mem_read(consumer_addr, 2) == struct.pack('<H', (work_index + work_entries) % work_count)
        for index, payload in enumerate([b''.join(payloads)] if merge else payloads):
            assert rebuilt.cpu.mem_read(HOST_RX_DESTINATION + index * 2048, len(payload)) == payload
            control, info = struct.unpack('<II', rebuilt.cpu.mem_read(host_slots[index], 8))
            assert control == (int(index + 1 == work_entries) << 29) | (sum(lengths) << 15) | (len(payload) << 1) | 1
            assert info == (0 if merge else (count << 29) | ((index + 1) << 26))

    def host_rx_fixture(self):
        traces = self.make()
        for trace in traces:
            self.map_host_rx_rings(trace)
        return traces

    def map_host_rx_rings(self, trace):
        trace.cpu.mem_map(HOST_RX, 0x1000)
        for queue, raw in enumerate(HOST_RX_RING_BASES):
            trace.cpu.mem_map(COMMAND | (raw & 0x3FFFFFFF), HOST_RX_RING_BYTES)
            trace.word(HOST_RX + 0x180 + queue * 16, raw)
            trace.word(HOST_RX + 0x184 + queue * 16, 512)

    def host_rx_publication(self, queue, producer, total, length, last, busy):
        stock, rebuilt = self.host_rx_fixture()
        stock.call(CODE + 0x9D6A)
        rebuilt.call(self.symbols['npu_wifi_host_rx_import'])
        ring = COMMAND | (HOST_RX_RING_BASES[queue] & 0x3FFFFFFF)
        descriptor = ring + producer * 24
        lookahead = ring + ((producer + 2) % 512) * 24
        producer_register = HOST_RX + 0x188 + queue * 16
        descriptor_seed = struct.pack('<6I', 0, 0xA5A5A5A5, 0x5A5A5A5A, HOST_RX_DESTINATION, 0x11223344, 0x55667788)
        payload = bytes((index * 7 + 13) & 0xFF for index in range(2048))

        writes = []
        for trace in (stock, rebuilt):
            trace.word(producer_register, producer)
            trace.cpu.mem_write(descriptor, descriptor_seed)
            if busy:
                trace.word(lookahead, 1)
            trace_writes = []
            writes.append(trace_writes)
            self.host_rx_dma_fixture(trace, trace_writes, payload)

            def record_write(cpu, access, address, size, value, log):
                if not checked_bank_message(cpu, address, size, value):
                    log.append((address, size, value))

            trace.cpu.hook_add(UC_HOOK_MEM_WRITE, record_write, trace_writes, begin=ring,
                               end=ring + HOST_RX_RING_BYTES - 1)
            trace.cpu.hook_add(UC_HOOK_MEM_WRITE, record_write, trace_writes, begin=producer_register,
                               end=producer_register + 3)

        flow_id, reason, fragments, metadata = 0x1234, 0x15, 9, 0xAA551122
        info = flow_id | (reason << 16) | (fragments << 26)
        rebuilt.cpu.mem_write(FIXTURE, struct.pack('<IIIHHB3x', HOST_RX_SOURCE, info, metadata, total, length, last))
        stock_result = stock.call(CODE + 0x9DAC, HOST_RX_SOURCE, total, queue, flow_id, reason, fragments, length, last,
                                  stack_words=(metadata,))
        rebuilt_result = rebuilt.call(self.symbols['npu_wifi_host_rx_submit'], queue, FIXTURE)
        expected_result = 0xFFFFFFFF if busy else 0
        assert stock_result == rebuilt_result == expected_result
        assert writes[0] == writes[1], (queue, producer, total, length, last, busy, writes)
        if busy:
            expected_writes = [(producer_register, 4, (producer - 1) % 512), (producer_register, 4, producer)]
            expected_descriptor = descriptor_seed
        else:
            copy_length = total if total <= 1660 else length
            control = (last << 29) | (total << 15) | (length << 1) | 1
            expected_writes = [(HOST_RX_DMA + 0x30, 4, HOST_RX_SOURCE),
                               (HOST_RX_DMA + 0x34, 4, HOST_RX_DESTINATION),
                               (HOST_RX_DMA + 0x38, 4, (copy_length << 16) | 0x23),
                               (HOST_RX_DMA + 0x204, 4, 8),
                               (descriptor + 8, 4, metadata), (descriptor + 4, 4, info), (descriptor, 4, control),
                               (producer_register, 4, (producer + 1) % 512)]
            expected_descriptor = struct.pack('<3I', control, info, metadata) + descriptor_seed[12:]
        assert writes[0] == expected_writes
        for trace in (stock, rebuilt):
            assert trace.cpu.mem_read(descriptor, 24) == expected_descriptor
            copied = 0 if busy else copy_length
            assert trace.cpu.mem_read(HOST_RX_DESTINATION, len(payload)) == payload[:copied].ljust(len(payload), b'\0')

    def host_rx_dma_fixture(self, trace, writes, payload, completes=True, source=HOST_RX_SOURCE,
                            lock_after_copy=False, shared_source=False, destination_size=0x1000, stall_on=0):
        registers = {}
        submissions = 0
        if not shared_source:
            trace.cpu.mem_map(source & ~0xFFF, 0x1000)
            trace.cpu.mem_write(source, payload)
        trace.cpu.mem_map(HOST_RX_DESTINATION, destination_size)

        def read(cpu, offset, size, _):
            assert offset == 0x204 and size == 4
            return registers.get(offset, 0)

        def write(cpu, offset, size, value, _):
            nonlocal submissions
            assert offset in (0x30, 0x34, 0x38, 0x204) and size == 4
            writes.append((HOST_RX_DMA + offset, size, value))
            if offset == 0x204:
                registers[offset] &= ~value
                return
            registers[offset] = value
            if offset == 0x38 and completes:
                submissions += 1
                if submissions == stall_on:
                    return
                assert value & 0xFFFF == 0x23
                dma_source = registers[0x30]
                physical_source = (dma_source & 0x3FFFFFFF) | COMMAND if shared_source else dma_source
                cpu.mem_write(registers[0x34], bytes(cpu.mem_read(physical_source, value >> 16)))
                registers[0x204] = 8
                if lock_after_copy:
                    trace.semaphore_granted = False

        trace.cpu.mmio_map(HOST_RX_DMA, 0x1000, read, None, write, None)

    def host_rx_invalid(self):
        _, rebuilt = self.host_rx_fixture()
        import_rings = self.symbols['npu_wifi_host_rx_import']
        submit = self.symbols['npu_wifi_host_rx_submit']
        queue_zero, queue_one = HOST_RX + 0x180, HOST_RX + 0x190
        for register, bad, good in ((queue_one, 0, HOST_RX_RING_BASES[1]),
                                    (queue_zero, 0, HOST_RX_RING_BASES[0]),
                                    (queue_zero, 0xBFFFF000, HOST_RX_RING_BASES[0]),
                                    (queue_one, HOST_RX_RING_BASES[0] + 4, HOST_RX_RING_BASES[1]),
                                    (queue_one, HOST_RX_RING_BASES[1] + 1, HOST_RX_RING_BASES[1]),
                                    (queue_one + 4, 511, 512)):
            rebuilt.word(register, bad)
            assert rebuilt.call(import_rings) == 0xFFFFFFFF
            rebuilt.word(register, good)
        assert rebuilt.call(import_rings) == 0
        rebuilt.cpu.mem_write(FIXTURE, struct.pack('<IIIHHB3x', HOST_RX_SOURCE, 0, 0, 64, 64, 1))
        assert rebuilt.call(submit, 2, FIXTURE) == 0xFFFFFFFF
        assert rebuilt.call(submit, 0, 0) == 0xFFFFFFFF
        for total, length, last in ((0, 0, 0), (64, 65, 1), (0x4000, 64, 0), (64, 64, 2), (3600, 3501, 0)):
            rebuilt.cpu.mem_write(FIXTURE, struct.pack('<IIIHHB3x', HOST_RX_SOURCE, 0, 0, total, length, last))
            assert rebuilt.call(submit, 0, FIXTURE) == 0xFFFFFFFF
        rebuilt.cpu.mem_write(FIXTURE, struct.pack('<IIIHHB3x', HOST_RX_SOURCE, 0, 0, 64, 64, 1))
        rebuilt.word(queue_zero + 8, 512)
        assert rebuilt.call(submit, 0, FIXTURE) == 0xFFFFFFFF
        rebuilt.word(queue_zero + 8, 0)
        descriptor = COMMAND | (HOST_RX_RING_BASES[0] & 0x3FFFFFFF)
        rebuilt.word(descriptor, 0x12345679)
        assert rebuilt.call(submit, 0, FIXTURE) == 0xFFFFFFFF
        assert rebuilt.cpu.mem_read(descriptor, 4) == struct.pack('<I', 0x12345679)

    def host_rx_dma_timeout(self):
        _, rebuilt = self.host_rx_fixture()
        writes = []
        self.host_rx_dma_fixture(rebuilt, writes, bytes(64), completes=False)
        submit = self.symbols['npu_wifi_host_rx_submit']
        rebuilt.cpu.mem_write(FIXTURE, struct.pack('<IIIHHB3x', HOST_RX_SOURCE, 0, 0, 64, 64, 1))
        descriptor = COMMAND | (HOST_RX_RING_BASES[0] & 0x3FFFFFFF)
        assert rebuilt.call(submit, 0, FIXTURE) == 0xFFFFFFFF
        assert not writes
        rebuilt.word(descriptor + 12, HOST_RX_DESTINATION)
        assert rebuilt.call(submit, 0, FIXTURE, step_limit=50000) == 0xFFFFFFFE
        assert rebuilt.call(submit, 0, FIXTURE) == 0xFFFFFFFE
        assert writes == [(HOST_RX_DMA + 0x30, 4, HOST_RX_SOURCE),
                          (HOST_RX_DMA + 0x34, 4, HOST_RX_DESTINATION),
                          (HOST_RX_DMA + 0x38, 4, (64 << 16) | 0x23)]
        assert rebuilt.cpu.mem_read(descriptor, 12) == bytes(12)
        assert rebuilt.cpu.mem_read(HOST_RX + 0x188, 4) == bytes(4)


def main():
    parser = argparse.ArgumentParser(description='Compare stock and rebuilt RV32 mailbox routines in isolation')
    parser.add_argument('--firmware', required=True, type=Path)
    parser.add_argument('--data', required=True, type=Path)
    parser.add_argument('--elf', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--boot-only', action='store_true')
    args = parser.parse_args()
    stock = args.firmware.read_bytes()
    stock_data = args.data.read_bytes()
    for name, content in (('firmware', stock), ('data', stock_data)):
        if hashlib.sha256(content).hexdigest() != STOCK_DIGESTS[name]:
            parser.error(f'Unexpected stock {name} digest')
    elf_bytes = args.elf.read_bytes()
    pair = FirmwarePair(stock, stock_data, ELFFile(BytesIO(elf_bytes)))
    if args.boot_only:
        profiles = ((0x10, 0, 1, True), (0xF, 1, 0x7A, False), (0xF, 0, 0x320, True))
        for profile in profiles:
            pair.boot_smoke(*profile)
        result = {'passed': True, 'cold_boot_cases': len(profiles), 'harts_per_case': list(range(8)),
                  'retained_sram': True, 'secondary_first': True,
                  'elf_sha256': hashlib.sha256(elf_bytes).hexdigest(), 'unicorn': __version__}
        args.output.write_text(json.dumps(result, indent=2) + '\n')
        print(f'PASS: {len(profiles)} RV32 cold-boot profiles')
        return
    counts = {'slot': 0, 'shared': 0, 'notify': 0, 'wifi_setter': 0, 'wifi_counter': 0, 'wifi_rx_rings': 0}
    counts['tunnel_slot'], tunnel_guards = tunnel_cases(pair, CODE, GLOBAL, COMMAND, SRAM)
    counts['tunnel_reassembly'], tunnel_reassembly_guards = tunnel_reassembly_cases(pair, CODE, GLOBAL, COMMAND)
    counts['tunnel_segments'], tunnel_segment_guards = tunnel_segment_cases(pair, CODE, COMMAND)
    counts['tunnel_ipv4_following'], tunnel_ipv4_guards = tunnel_ipv4_following_cases(pair, CODE, GLOBAL, COMMAND)
    counts['tunnel_ipv6_following'], tunnel_ipv6_guards = tunnel_ipv6_following_cases(pair, CODE, GLOBAL, COMMAND)
    hwnat_results = [pair.wifi_hwnat_init(sync) for sync in (False, True)]
    counts['wifi_hwnat_init'] = sum(result[0] for result in hwnat_results)
    counts['wifi_pcie_state'] = sum(pair.wifi_pcie_state(sync) for sync in (False, True))
    fixed_results = [pair.wifi_last_rate_and_init(sync) for sync in (False, True)]
    counts['wifi_last_rate_and_init'] = sum(result[0] for result in fixed_results)
    empty_results = [pair.wifi_empty_controls(sync) for sync in (False, True)]
    counts['wifi_empty_controls'] = sum(result[0] for result in empty_results)
    timer_cases = tuple(itertools.product((0, 7, 0x100, 0x107, 0x203, 0x307),
                                          (0, 0x20, 0x2000000, 0xFFEFFFFF)))
    for case in timer_cases:
        pair.timer_irq(*case)
    counts['plic_timer_irq'] = len(timer_cases)
    pair.last_hart_mailbox()
    counts['hart7_mailbox_irq'] = 1
    counts['uart_boot_sequence'] = pair.uart_boot_sequence()
    counts['console_transmit'] = pair.console_transmit()
    for hart, command, synchronous, parameter in itertools.product(
            range(8), range(8), (0, 1), (0x81234004, 0xc1234004)):
        pair.slot(hart, hart + 8, (command << 11) | synchronous, True, parameter=parameter)
    counts['raw_slot_dma_callbacks'] = 8 * 8 * 2 * 2
    for synchronous, parameter in itertools.product((0, 1), (0x81234004, 0xc1234004)):
        pair.shared_interrupt(synchronous, parameter)
    counts['shared_slot_dma_alias'] = 4
    for hart, command, synchronous in itertools.product(range(8), range(8), (0, 1)):
        pair.registered_buffer(hart, command, synchronous)
    counts['registered_buffer'] = 8 * 8 * 2
    for hart in range(8):
        for command in range(16):
            for status_flags in (0x41, 0x48, 0x49):
                pair.slot(hart, hart + 8, 0xABCD0000 | (command << 11) | status_flags, bool(command % 2))
                counts['slot'] += 1
        pair.slot(hart, ((hart + 1) % 8) + 8, 1, False)
        pair.slot(hart, hart + 8, 1, False, stuck_ack=1 << hart)
        counts['slot'] += 2
    for function_type in range(16):
        for function_id in range(33):
            pair.shared(function_type, function_id)
            counts['shared'] += 1
    for function_type, function_id in ((1, 0), (1, 30), (2, 0), (3, 0), (3, 9), (4, 0)):
        pair.shared(function_type, function_id, installed=True)
        counts['shared'] += 1
    for synchronous in (False, True):
        pair.shared_interrupt(synchronous)
        counts['slot'] += 1
    for hart in range(8):
        for ack_on in range(32):
            pair.notify(hart, ack_on)
            counts['notify'] += 1
        for ack_on in (0, 1):
            pair.notify(hart, ack_on, semaphore_granted=False)
            counts['notify'] += 1
    for (header, function_id), payloads in WIFI_SET_CASES.items():
        for payload in payloads:
            for synchronous in (True, False):
                pair.wifi_setter(header, function_id, payload, synchronous)
                counts['wifi_setter'] += 1
    for synchronous in (True, False):
        for used, records in ((0, ()), (0xC041, ((1, 0x3E800000),)), (0xC080, ((1, 0x3E800000),))):
            for order in itertools.permutations((0, 1, 2)):
                selectors = order + (0, 1, 15, 2)
                pair.wifi_counters(selectors, synchronous, used, records)
                counts['wifi_counter'] += len(selectors)
        for used, selectors in ((0x77FF1, (0, 1, 15)), (0x77F80, (15, 0, 1, 2))):
            pair.wifi_counters(selectors, synchronous, used)
            counts['wifi_counter'] += len(selectors)
        selectors = (0, 1, 2, 15, 1, 0)
        pair.wifi_counters(selectors, synchronous, cold=True)
        counts['wifi_counter'] += len(selectors)
        for used in (0, 0x1234, SRAM_SIZE - 1024, SRAM_SIZE - 16):
            for first in (0, 1):
                selectors = (first, 1 - first, 2, 15, first)
                pair.wifi_counters(selectors, synchronous, used=used, function_id=5)
                counts['wifi_counter'] += len(selectors)
        for port, order, ring_counts in itertools.product(range(4), ((1, 0), (0, 1)), ((768, 768), (1, 19))):
            pair.wifi_rx_rings(port, order, ring_counts, synchronous, watch_wcid_init=ring_counts == (1, 19))
            counts['wifi_rx_rings'] += 1
    ring_safety_cases = tuple(itertools.product(range(2), (0, 3)))
    for selector, available in ring_safety_cases:
        pair.wifi_rx_pool_exhaustion(selector, available)
    tdma_cases = tuple(itertools.product(range(2), (0, 1023), (97, 256),
                                         ('released', 'unbound', 'unbound_other_band', 'host_full',
                                          'no_space', 'desc_busy', 'invalid_fifo', 'lock_retry')))
    for case in tdma_cases:
        pair.wifi_rx_tdma(*case)
    counts['wifi_rx_tdma'] = len(tdma_cases)
    tdma_start_cases = (0, 0x13579BDF, 0xFFFFFFFF)
    for seed in tdma_start_cases:
        stock, rebuilt, _ = pair.wifi_rx_rings(2, (1, 0), (768, 768), True)
        pair.wifi_rx_tdma_prepare(stock, rebuilt, start=seed)
    counts['wifi_rx_tdma_start'] = len(tdma_start_cases)
    pair.wifi_rx_tdma_irq()
    counts['wifi_rx_tdma_irq'] = 8
    route_modes = ('untranslated', 'rxd_error_25', 'rxd_error_28', 'rxd_error_29',
                   'limited', 'disabled', 'forced', 'force_last_zero',
                   'other_policy', 'normal_host', 'normal_no_wcid', 'normal_nondat', 'host_full', 'tdma_full',
                   'normal_rxd_error_25', 'normal_untranslated')
    route_cases = tuple((selector, 'tdma', groups) for selector, groups in itertools.product(range(2), range(16)))
    route_cases += tuple(itertools.product(range(2), route_modes, (0,)))
    for case in route_cases:
        pair.wifi_rx_route(*case)
    counts['wifi_rx_classified_route'] = len(route_cases)
    counter_sequences = (((('rx_retry', 100),), 1, 1), ((100, 102, 101), 2, 3), ((100, 100), 1, 1))
    counter_cases = tuple(itertools.product(range(2), (False, True), counter_sequences))
    for selector, bridge, (steps, in_order, dispatched) in counter_cases:
        pair.wifi_rx_ba(selector, (8, 99), steps, bridge=bridge,
                        expected_counts=(in_order, 0, len(steps) + (dispatched if bridge else 0)))
    counts['wifi_rx_ba_counters'] = len(counter_cases)
    for selector, behavior in itertools.product(range(2), ('release_retry', 'ba_pending')):
        pair.wifi_rx_route(selector, behavior)
    ba_scenarios = (((8, 99), (100, 103, 103, 102, 101, 100, 116, 115, 117)),
                    ((8, 4093), (4094, 0, 2, 4095, 1, 4095, 9, 10, 8)),
                    ((8, 99), (100, 103, 106, (4, 200), 200, 203, (0, 0), 205)),
                    ((4, 99), (100, 103, 104, 106, 107, 105, 108)),
                    ((8, 99), (95, 100, 96, 97, 98, 99)),
                    ((8, 99), (100, 104, 102, 105, ('bar', 99), ('bar', 100), ('bar_retry', 104), 106)),
                    ((8, 4093), (4094, 1, 3, ('bar', 0), 2, ('bar', 3))),
                    ((8, 99), (('bar', 110), 112)),
                    ((8, 99), (100, 102, 103, ('host_full', 1), 101, 104)),
                    ((8, 99), (100, 102, ('scan_hold', 9), ('scan', 10), ('clock', 16), 103, 105,
                               ('scan', 20), ('scan', 30))),
                    ((8, 4093), (('scan', 0xFFFFFFFA), 4094, 0, ('clock', 0), 1, 3, ('scan', 5),
                                  ('scan', 15))),
                    ((8, 99), (('timeout_one', 0xCAFE0003), ('timeout_all', 0x12340005), 100,
                               ('clock', 7), 102, ('scan', 10), ('scan', 20))),
                    ((8, 99), (100, 102, 103, ('storage_busy', 0x529C0000), ('flush_retry', 101), 104)))
    for selector, (initial, steps) in itertools.product(range(2), ba_scenarios):
        pair.wifi_rx_ba(selector, initial, steps)
    counts['wifi_rx_ba'] = 2 * sum(2 + sum(not isinstance(step, tuple) or step[0] not in ('host_full', 'clock', 'storage_busy')
                                        for step in steps) for _, steps in ba_scenarios)
    ba_tdma_steps = (100, 103, 105, 101, 102, ('bar', 105), 107, ('scan', 11))
    for selector in range(2):
        pair.wifi_rx_ba(selector, (8, 99), ba_tdma_steps, bridge=True)
    counts['wifi_rx_ba_tdma'] = 2 * (len(ba_tdma_steps) + 2)
    amsdu_scenarios = (
        (100, ('amsdu', 103, 3), ('amsdu', 103, 2), ('amsdu', 103, 1), 101, 102),
        (100, ('amsdu', 102, 3), 101, 103, ('amsdu', 102, 1)),
        (100, ('amsdu', 101, 3), ('amsdu', 101, 2), ('amsdu', 101, 1), 102),
        (100, ('amsdu', 101, 3), 103, 102, ('amsdu', 101, 1)),
        (100, ('amsdu', 103, 2), ('amsdu', 103, 1), 101, 102),
        (100, ('amsdu', 101, 3), ('bar', 101), 102, ('amsdu', 101, 1)),
        (100, ('amsdu', 103, 3), ('amsdu', 103, 2), ('bar', 103), ('amsdu', 103, 1)),
        (100, ('amsdu', 103, 3), ('amsdu', 103, 2), (4, 200), 200),
        (100, ('amsdu', 103, 3), ('amsdu', 103, 2), ('scan', 11), ('amsdu', 103, 1)),
        (100, ('amsdu', 103, 3), ('amsdu', 103, 2), ('amsdu', 103, 1), 101, ('subframe_retry', 102), 104),
        (100, ('amsdu', 103, 3), ('amsdu', 103, 2), ('amsdu', 103, 1), 105, ('starve', 106)),
        (100, ('amsdu', 103, 3), ('amsdu', 103, 2), ('host_full', 1), ('starve', 105)),
    )
    for selector, steps in itertools.product(range(2), amsdu_scenarios):
        pair.wifi_rx_ba(selector, (8, 99), steps)
    for selector in range(2):
        pair.wifi_rx_ba(selector, (8, 99), amsdu_scenarios[0], bridge=True)
    counts['wifi_rx_ba_amsdu'] = 2 * (sum(2 + sum(not isinstance(step, tuple) or step[0] != 'host_full'
                                                for step in steps) for steps in amsdu_scenarios)
                                     + len(amsdu_scenarios[0]) + 2)
    station_ids = (1, 150, 151, 255)
    for selector, wcid in itertools.product(range(2), station_ids):
        pair.wifi_rx_ba(selector, (8, 99), (100, ('amsdu', 103, 3), ('amsdu', 103, 2),
                                           ('tid', 7), (8, 200), 201, 203, ('delete', 0), ('delete', wcid),
                                           204, (8, 99), 100, ('tid', 4), (8, 206), 207), station_id=wcid)
    counts['wifi_rx_delete_sta'] = 15 * 2 * len(station_ids)
    service_steps = (('rx', 100), ('rx_retry', 102), ('service', 9), ('service', 10),
                     ('service', 11), ('service', 20), ('rx', 103))
    for selector in range(2):
        pair.wifi_rx_ba(selector, (8, 99), service_steps)
    counts['wifi_rx_service'] = 2 * (len(service_steps) + 2)
    rx_single_cases = ((0, 0, 0, 1536, 0, None), (0, 126, 126, 1536, 0, 64),
                       (0, 767, 127, 2000, 2999, 1660), (0, 127, 127, 2999, 0, 128),
                       (1, 0, 0, 1536, 0, 64), (1, 127, 0, 1536, 0, 128),
                       (1, 128, 0, 2999, 1, 1660), (1, 767, 0, 2000, 2999, 128),
                       (1, 767, 0, 2999, 0, 128), (1, 0, 0, 2999, 0, None))
    for case in rx_single_cases:
        pair.wifi_rx_single(*case)
    counts['wifi_rx_single'] = len(rx_single_cases)
    pair.wifi_rx_single_guards()
    for selector, at_end, behavior, metadata in itertools.product(
            range(2), (False, True), ('done', 'host_busy', 'work_busy', 'dma_stall', 'release_retry'), (False, True)):
        pair.wifi_rx_work(selector, at_end, behavior, metadata)
    counts['wifi_rx_direct_work'] = 24
    chain_cases = tuple(itertools.product(range(2), (False, True),
                                          ((301, 201), (1300, 360), (1300, 361), (1001, 430, 390), (249,) * 7)))
    for case in chain_cases:
        pair.wifi_rx_chain(*case)
    chain_incomplete = tuple(itertools.product(range(2), (False, True)))
    for selector, wrapped in chain_incomplete:
        pair.wifi_rx_chain(selector, wrapped, (1001, 430, 390), 'incomplete')
    counts['wifi_rx_chain'] = len(chain_cases) + len(chain_incomplete)
    runtime_cases = tuple(itertools.product(range(2), ((301, 201), (1001, 430, 390))))
    for selector, lengths in runtime_cases:
        pair.wifi_rx_chain(selector, True, lengths, 'runtime')
    counts['wifi_rx_runtime'] = len(runtime_cases)
    chain_pressure = tuple(itertools.product(range(2), (False, True), ((301, 201), (1001, 430, 390)),
                                             ('pool_empty', 'both_empty', 'late_work_busy', 'first_work_busy')))
    chain_pressure += tuple((selector, True, (1001, 430, 390), 'pool_short') for selector in range(2))
    for case in chain_pressure:
        pair.wifi_rx_chain(*case)
    counts['wifi_rx_chain_pressure'] = len(chain_pressure)
    statistics_cases = tuple(itertools.product((0, 1, 15), (False, True), (False, True)))
    for case in statistics_cases:
        pair.wifi_statistics(*case)
    counts['wifi_rx_statistics'] = len(statistics_cases)
    statistics_rx_cases = tuple(itertools.product(range(2), ('normal_disabled', 'normal_untranslated',
                                                            'normal_rxd_error_25', 'normal_nondat'),
                                                  (0, 1, 15, 16, 17, 31, 32, 47, 63), (127, 128)))
    for selector, behavior, rxtype, station in statistics_rx_cases:
        pair.wifi_rx_route(selector, behavior, rxtype=rxtype, station_id=station, statistics_overflow=True)
    for selector, groups in itertools.product(range(2), range(16)):
        pair.wifi_rx_route(selector, 'normal_untranslated', header_groups=groups, statistics_overflow=True)
    for selector in range(2):
        pair.wifi_rx_route(selector, 'tdma', statistics_overflow=True)
    counts['wifi_rx_statistics_types_lanes_overflow'] = len(statistics_rx_cases) + 34
    short_statistics = tuple(itertools.product(range(2), (False, True), (1, 11, 12, 41)))
    for case in short_statistics:
        pair.wifi_statistics_short(*case)
    sram_diagnostic_cases = tuple(itertools.product((0, 1, 15), (False, True), (False, True)))
    for case in sram_diagnostic_cases:
        pair.wifi_sram_diagnostic(*case)
    counts['wifi_sram_diagnostic'] = len(sram_diagnostic_cases)
    diagnostic_records = (((1, SRAM), (2, 0), (3, SRAM + 16)),
                          tuple((index + 1, SRAM + index * 16) for index in range(100)))
    for records in diagnostic_records:
        pair.wifi_sram_diagnostic(15, False, False, records=records, recorded_count=0)
    counts['wifi_sram_diagnostic_records'] = len(diagnostic_records)
    pair.wifi_sram_diagnostic(0, True, False, uart_ready=False)
    for stop in (0, 1, 17):
        pair.wifi_sram_diagnostic(0, True, False, stop_after=stop)
    retry_cases = (('producer', None, 4), ('producer', 0, None), ('producer', 1, 2),
                   ('producer', 256, None), ('producer', 257, 2), ('producer', 65535, 256),
                   ('scan', 0, None), ('scan', 1, 2), ('scan', 3, None), ('scan', 256, 257),
                   ('scan_shared', 2, 2), ('scan_shared', 3, 2),
                   ('host', None, 4), ('host', 0, None), ('host', 1, 2), ('host', 256, 257),
                   ('submit', 0, None), ('submit', 1, 2), ('submit', 256, 257))
    for selector, retry in itertools.product(range(2), retry_cases):
        pair.wifi_rx_chain(selector, True, (1001, 430, 390), retry=retry)
    counts['wifi_rx_error_retries'] = len(retry_cases) * 2
    pair.wifi_rx_chain(0, True, (1001, 430, 390), retry=('scan_max', 65535, None))
    _, retry_guard = pair.make()
    retry_guard.call(pair.symbols['npu_mailbox_init'])
    retry_guard.cpu.mem_write(COMMAND, struct.pack('<III', 0x1f, 15, 0xbeefcafe))
    for length, expected in ((8, 0), (9, 0), (10, 1)):
        assert retry_guard.call(pair.symbols['npu_mbox_dispatch_shared'], 0, length, 0) == expected
        assert retry_guard.cpu.mem_read(pair.symbols['wifi_rx_error_retries'], 2) == struct.pack('<H', 0xcafe if expected else 0)
    chain_faults = tuple(itertools.product(range(2), ('late_host_busy', 'late_dma_stall', 'chain_release_retry')))
    for selector, fault in chain_faults:
        pair.wifi_rx_chain(selector, True, (1001, 430, 390), fault)
    host_rx_cases = tuple(itertools.product(range(2), (0, 2, 509, 510, 511),
                                            ((64, 64, 1), (1660, 1660, 1), (1800, 1440, 0),
                                             (1800, 360, 1)), (False, True)))
    for queue, producer, (total, length, last), busy in host_rx_cases:
        pair.host_rx_publication(queue, producer, total, length, last, busy)
    counts['wifi_host_rx'] = len(host_rx_cases)
    pair.host_rx_invalid()
    pair.host_rx_dma_timeout()
    result = {'passed': True, 'cases': counts, 'unicorn': __version__, 'stock_sha256': STOCK_DIGESTS['firmware'],
              'rebuild_only_cases': {'tunnel_slot_guards': tunnel_guards,
                                     'tunnel_reassembly_inputs_release': tunnel_reassembly_guards,
                                     'wifi_statistics_truncated_reply': 4,
                                     'wifi_statistics_short_frame_no_wrap': len(short_statistics),
                                     'wifi_sram_diagnostic_length_and_uart_busy': 7,
                                     'tunnel_segment_inputs_full': tunnel_segment_guards,
                                     'tunnel_ipv4_following_inputs_retry': tunnel_ipv4_guards,
                                     'tunnel_ipv6_following_inputs_retry': tunnel_ipv6_guards,
                                     'wifi_rx_error_retry_length_and_no_wrap': 4,
                                     'wifi_hwnat_truncation': sum(result[1] for result in hwnat_results),
                                     'wifi_last_rate_and_init_truncation': sum(result[1] for result in fixed_results),
                                     'wifi_empty_controls_truncation': sum(result[1] for result in empty_results),
                                     'wifi_rx_pool_exhaustion_and_lock': len(ring_safety_cases),
                                     'wifi_rx_single_guard_and_retry': 8,
                                     'wifi_rx_direct_dma_stall_and_release_retry': 16,
                                     'wifi_rx_chain_faults': len(chain_faults),
                                     'wifi_rx_tdma_lock_and_duplicate_completion': 12,
                                     'wifi_rx_classified_route_guards': 4,
                                     'wifi_rx_ba_bar_lock_retry': 2,
                                     'wifi_rx_ba_flush_retry_and_busy_storage': 4,
                                     'wifi_rx_ba_subframe_retry': 2,
                                     'wifi_rx_ba_starvation_lock_retry': 4,
                                     'wifi_rx_delete_sta_lock_retry': 2 * len(station_ids),
                                     'wifi_rx_service_held_buffer': 2,
                                     'wifi_host_rx_invalid': 15, 'wifi_host_rx_dma_failure': 3},
              'stock_data_sha256': STOCK_DIGESTS['data'],
              'elf_sha256': hashlib.sha256(elf_bytes).hexdigest(),
              'modeled': ['mailbox and semaphore MMIO', 'mapped command buffer', 'stub callbacks',
                          'hart0 slot 1 tunnel configuration, SRAM table and mailbox replies',
                          'per-case mhartid CSR', 'cold SRAM setup',
                          'timer 0 clock selection, PLIC claim and completion, and 10 ms BA tick',
                          'Connac2 RX descriptors, auxiliary SRAM allocations and PCIe maps',
                          'Connac2 single-buffer consumption, rearm and ID return',
                          'Connac2 16-byte work enqueue, dequeue and ownership through host DMA',
                          'Connac2 multibuffer reassembly and 12-byte work groups through host DMA',
                          'TDMA engine setup, IRQ cursor checks, submit, completion release and unbound host fallback',
                          'Connac2 single-buffer RX classification and policy routing through SET 3, 9 and 29',
                          'Connac2 SET 4, 6, 10, 11 and 16, MPDU and A-MSDU reorder, delivery, station cleanup and timeout',
                          'host RX ring import, DMA copy and descriptor publication'],
              'stubbed_stock_helpers': ['logging', 'poll delay', 'RX classification for the single-buffer cases'],
              'fixture_initialization': ['zeroed reserved descriptor bits in the stock multi-buffer stack scratch'],
              'excluded': ['full boot', 'live hardware timing', 'dynamic callback registration',
                           'live RX scheduling, TDMA interrupt delivery and Wi-Fi forwarding',
                           'FE tunnel engine and slot 1 diagnostic selectors 1 and 2',
                           'Wi-Fi/PPE handlers other than type 1 IDs 0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 29, 30 and type 3 IDs 1, 2, 3, 4, 5, 9']}
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(f'PASS: {sum(counts.values())} stock/rebuilt RV32 mailbox comparisons: {counts}')
    print(f"PASS: {sum(result['rebuild_only_cases'].values())} rebuilt RV32 guard and failure cases")


if __name__ == '__main__':
    main()
