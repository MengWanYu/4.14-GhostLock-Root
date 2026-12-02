import struct, sys
p='kernel/vmlinux_y7s_A11.elf'
d=open(p,'rb').read()
assert d[:4]==b'\x7fELF'
e_phoff=struct.unpack_from('<Q',d,0x20)[0]
e_phentsize=struct.unpack_from('<H',d,0x36)[0]
e_phnum=struct.unpack_from('<H',d,0x38)[0]
segs=[]
for i in range(e_phnum):
    off=e_phoff+i*e_phentsize
    p_type=struct.unpack_from('<I',d,off)[0]
    if p_type!=1: continue
    p_offset,p_vaddr,p_paddr,p_filesz,p_memsz=struct.unpack_from('<QQQQQ',d,off+8)
    segs.append((p_vaddr,p_filesz,p_offset))
def rd(vaddr,n):
    for v,sz,o in segs:
        if v<=vaddr<v+sz:
            fo=o+(vaddr-v)
            return d[fo:fo+n]
    return None
import re
# find init_task address from ELF symtab
import subprocess
nm=subprocess.run(['G:/ndk/android-ndk-r27c/toolchains/llvm/prebuilt/windows-x86_64/bin/llvm-nm.exe','--defined-only',p],capture_output=True,text=True).stdout
want={'init_task','init_cred','init_user_ns','root_user','kern_table','selinux_state','modules_disabled','kthreadd_task','init_pid_ns','selinux_enforcing','avc_cache_threshold'}
addr={}
for line in nm.splitlines():
    parts=line.split()
    if len(parts)==3 and parts[2] in want:
        addr[parts[2]]=int(parts[0],16)
for k in sorted(addr): print(k,hex(addr[k]))
it=addr.get('init_task')
if it:
    b=rd(it,0x900)
    print('--- self-pointers inside init_task (offset : value) ---')
    for off in range(0,0x900-8,8):
        v=struct.unpack_from('<Q',b,off)[0]
        if v==it+off: print(hex(off),'self @',hex(it+off))
