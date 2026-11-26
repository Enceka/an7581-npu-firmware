"""Execute legacy AN7581 IFC setters from the stock AArch64 module.
Only process-local emulated MMIO is used. Emit the exact TCAM/action pages.
"""
import argparse, hashlib, json, struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
from unicorn.arm64_const import *


def main():
 p=argparse.ArgumentParser();p.add_argument('--module',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 with a.module.open('rb') as f:
  e=ELFFile(f);u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);bases={};symtab=e.get_section_by_name('.symtab');symbols=list(symtab.iter_symbols())
  for i,s in enumerate(e.iter_sections()):
   if not s['sh_flags']&2:continue
   base=0x10000000+i*0x100000;bases[i]=base;u.mem_map(base,(s['sh_size']+4095)&~4095 or 4096)
   if s['sh_type']!='SHT_NOBITS':u.mem_write(base,s.data())
  def address(s):return bases[s['st_shndx']]+s['st_value']
  names={s.name:address(s) for s in symbols if s['st_shndx'] in bases};calls={}
  for s in e.iter_sections():
   if s['sh_type']!='SHT_RELA' or s['sh_info'] not in bases:continue
   for r in s.iter_relocations():
    place=bases[s['sh_info']]+r['r_offset'];sym=symbols[r['r_info_sym']];kind=r['r_info_type'];add=r['r_addend'];target=address(sym)+add if sym['st_shndx'] in bases else None
    if kind in (282,283):
     if target is None:calls[place]=(sym.name,kind==282);continue
     w=(0x94000000 if kind==283 else 0x14000000)|(((target-place)//4)&0x3ffffff)
    elif kind==275:
     if target is None:continue
     imm=((target>>12)-(place>>12))&0x1fffff;w=struct.unpack('<I',u.mem_read(place,4))[0];w=(w&~0x60ffffe0)|((imm&3)<<29)|((imm>>2)<<5)
    elif kind==277:
     if target is None:continue
     w=struct.unpack('<I',u.mem_read(place,4))[0];w=(w&~0x3ffc00)|((target&4095)<<10)
    elif kind==257:
     if target is not None:u.mem_write(place,struct.pack('<Q',target))
     continue
    else:continue
    u.mem_write(place,struct.pack('<I',w))
  u.mem_map(0x30000000,4096);u.mem_map(0x40000000,0x20000);u.mem_map(0x50000000,4096)
  tables={};regs={};trace=[]
  def hook(cpu,pc,size,_):
   if pc not in calls:return
   name,tail=calls[pc];x0=cpu.reg_read(UC_ARM64_REG_X0);x1=cpu.reg_read(UC_ARM64_REG_X1)
   if name=='set_frame_engine_data':
    addr=x0&0x1fffffff;regs[addr]=x1&0xffffffff;trace.append([addr,x1&0xffffffff])
    if addr==0x1fb50204:
     index=(x1>>16)&255;page=(x1>>8)&15;bank=(x1>>4)&7;key=(bank,index,page);counts=(2,2,(2,3,1)[page] if page<3 else 4)
     n=counts[bank]
     if x1&2:tables[key]=[regs.get(0x1fb50210+4*i,0) for i in range(n)]
     else:
      for i,v in enumerate(tables.get(key,[0]*n)):regs[0x1fb50210+4*i]=v
     regs[addr]=x1|0x80000000
    cpu.reg_write(UC_ARM64_REG_X0,0)
   elif name=='get_frame_engine_data':cpu.reg_write(UC_ARM64_REG_X0,regs.get(x0&0x1fffffff,0))
   elif name=='_printk':cpu.reg_write(UC_ARM64_REG_X0,0)
   else:raise AssertionError('unexpected external '+name)
   cpu.reg_write(UC_ARM64_REG_PC,cpu.reg_read(UC_ARM64_REG_LR) if tail else pc+4)
  u.hook_add(UC_HOOK_CODE,hook)
  def call(name,param):
   u.mem_write(0x50000000,bytes(param));u.reg_write(UC_ARM64_REG_X0,0x50000000);u.reg_write(UC_ARM64_REG_SP,0x40010000);u.reg_write(UC_ARM64_REG_LR,0x30000000)
   u.emu_start(names[name],0x30000000,count=100000)
   assert u.reg_read(UC_ARM64_REG_PC)==0x30000000,name
  outputs=[]
  for family in (4,6):
   tables.clear();regs.clear()
   for name,value in [('IPv4VLD',int(family==4)),('IPv6VLD',int(family==6))]:
    param=bytearray(64);param[0x10]=1;struct.pack_into('<I',param,0x14,54+(family==6));struct.pack_into('<II',param,0x1c,value,1);call('ifc_set_field_'+name,param)
   expected={page:[0,0] for page in range(9)};expected[8]=[0x42 if family==4 else 0x41,0xc3]
   for page,v in expected.items():assert tables[(0,54+(family==6),page)]==v,(family,page,tables,v)
   outputs.append(dict(family=family,row=54+(family==6),tcam=expected))
  param=bytearray(64);param[0x12]=1;struct.pack_into('<IIIIIII',param,0x14,55,1,1,0,1,6,7);call('ifc_set_action_forcePort',param)
  action={0:[0x600,0],1:[0,0x10000000,0x1c00],2:[0xc0000000]}
  for page,v in action.items():assert tables[(2,55,page)]==v,(page,tables[(2,55,page)],v)
  out={'passed':True,'stock_module_sha256':hashlib.sha256(a.module.read_bytes()).hexdigest(),'generic_ip_rules':outputs,'action':action,'action_selector':1,'force_port':6,'nbq':7,'mmio_writes':len(trace),'format':'legacy AN7581 nine-page TCAM and 2/3/1-word action'}
  a.output.write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(out))
if __name__=='__main__':main()
