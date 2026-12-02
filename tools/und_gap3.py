#!/usr/bin/env python3
"""und_gap3.py — RE the last 3 UND-gap symbols: init_mm, tasklist_lock, __set_fixmap.

Method (donor->vendor anchor porting):
  1. donor: locate the 3 symbols via donor vmlinux full symtab.
     - init_mm: dump its byte template; find its mmlist self-pair offset.
     - tasklist_lock / __set_fixmap: scan donor text for ADRP+ADD/BL refs to them;
       record function name + masked instruction window as porting template.
  2. vendor: replay:
     - init_mm: find double self-pairs (X, X+8) in vendor RELA; candidate init_mm =
       X - mmlist_off; verify content template at that address (mm_users=2 etc.).
     - tasklist_lock: search vendor text for each donor template (masked imms);
       on hit, recompute the ADRP+ADD -> &tasklist_lock.
     - __set_fixmap: same, but the reference is a BL (call) — search vendor text
       for the masked code window around donor BL sites is fragile; instead we
       search vendor for a masked image of donor __set_fixmap's own first 16 insns.
usage: python tools/und_gap3.py   (paths hardcoded for y7s-adapt)
"""
import struct, sys, json

DONOR = r"build/linux-4.14.186/vmlinux"
VENDOR = r"kernel/vmlinux_y7s_A11.elf"

def elf_sections(d):
    e_shoff, = struct.unpack_from("<Q", d, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 0x3A)
    out = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        name, typ, flags, addr, offset, size, link, info, align, entsize = struct.unpack_from("<IIQQQQIIQQ", d, o)
        out.append((name, typ, addr, offset, size, link, entsize))
    shoff = e_shoff + e_shstrndx * e_shentsize
    _, _, _, _, stroff, strsize, _, _, _, _ = struct.unpack_from("<IIQQQQIIQQ", d, shoff)
    secs = {}
    for name, typ, addr, offset, size, link, entsize in out:
        end = d.index(b"\0", stroff + name)
        nm = d[stroff + name:end].decode(errors="replace")
        if size:
            secs[nm] = (typ, addr, offset, size, link, entsize)
    return secs

def elf_symtab(d, secs):
    syms = {}
    for nm, (typ, addr, offset, size, link, entsize) in secs.items():
        if typ == 2:
            stroff, strsize = None, None
            for nm2, (t2, a2, o2, s2, l2, e2) in secs.items():
                if nm2 == ".strtab":
                    stroff, strsize = o2, s2
            if stroff is None: continue
            strtab = d[stroff:stroff + strsize]
            for j in range(size // 24):
                o = offset + j * 24
                st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", d, o)
                if st_name == 0 or not st_value: continue
                e = strtab.index(b"\0", st_name)
                s = strtab[st_name:e].decode(errors="replace")
                if s and s not in syms:
                    syms[s] = (st_value, st_size, st_info, st_shndx)
    return syms

def va2off(addr, loads):
    for v, fsz, off, fl in loads:
        if v <= addr < v + fsz:
            return off + (addr - v)
    return None

def load_pt(d):
    e_phoff, = struct.unpack_from("<Q", d, 0x20)
    e_phentsize, e_phnum = struct.unpack_from("<HH", d, 0x36)
    loads = []
    for i in range(e_phnum):
        o = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", d, o)
        p_offset, p_vaddr, _, p_filesz, _ = struct.unpack_from("<QQQQQ", d, o + 8)
        if p_type == 1 and p_filesz:
            loads.append((p_vaddr, p_filesz, p_offset, p_flags))
    return loads

def adrp_target(insn, pc):
    if (insn >> 24) & 0x9F != 0x90: return None
    rd = insn & 0x1F
    immlo = (insn >> 29) & 3
    immhi = (insn >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20): imm -= 1 << 21
    return (pc & ~0xFFF) + (imm << 12), rd

def add_imm(insn):
    # ADD Xd, Xn, #imm12 (optionally lsl 12); returns (rd, rn, imm) or None
    if (insn & 0x9F000000) != 0x91000000: return None
    rd = insn & 0x1F; rn = (insn >> 5) & 0x1F
    imm12 = (insn >> 10) & 0xFFF
    shift = (insn >> 22) & 1
    return rd, rn, (imm12 << 12 if shift else imm12)

def ldr_imm12(insn):
    # LDR Xt, [Xn, #imm12*8] (64-bit unsigned offset): 1111 1001 01 ...
    if (insn & 0xFFC00000) != 0xF9400000: return None
    rt = insn & 0x1F; rn = (insn >> 5) & 0x1F
    imm12 = (insn >> 10) & 0xFFF
    return rt, rn, imm12 * 8

def mask_insn(insn):
    # mask out ADRP immhi/immlo (keep opcode shape + regs), and ADD imm12
    if (insn >> 24) & 0x9F == 0x90:
        return (insn & 0x9F00001F) | 0x90000000 & 0  # keep only bits: opcode+rd
    if (insn & 0x9F000000) == 0x91000000 or (insn & 0xFFC00000) == 0xF9400000:
        return insn & 0xFFE00C1F  # drop imm fields, keep reg/opcode shape
    if (insn >> 26) == 0x25:  # BL
        return 0x94000000
    return insn

def scan_text_refs(d, loads, syms, targets, window=64):
    """find ADRP+ADD/LDR pairs in text computing to any of targets {addr: name}"""
    hits = []  # (func, va, tname)
    text_loads = [(v, fsz, off) for v, fsz, off, fl in loads if fl & 1]
    for v, fsz, off in text_loads:
        base = v
        n = fsz // 4
        for i in range(n - window):
            pc = base + i * 4
            o = off + i * 4
            insn = struct.unpack_from("<I", d, o)[0]
            at = adrp_target(insn, pc)
            if not at: continue
            page, rd = at
            for k in range(1, window):
                insn2 = struct.unpack_from("<I", d, o + k * 4)[0]
                r = add_imm(insn2)
                if r and r[1] == rd:
                    tgt = page + r[2]
                    if tgt in targets or (page + 0x1000 > tgt and tgt in targets):
                        if tgt in targets:
                            # find enclosing function
                            fn = None
                            for name, (va, sz, info, shndx) in syms.items():
                                if shndx != 0 and sz and va <= pc < va + sz and (info & 0xF) == 2:
                                    fn = name; break
                            hits.append((fn, pc, targets[tgt], i, o))
                    break
                r2 = ldr_imm12(insn2)
                if r2 and r2[1] == rd:
                    tgt = page + r2[2]
                    if tgt in targets:
                        fn = None
                        for name, (va, sz, info, shndx) in syms.items():
                            if shndx != 0 and sz and va <= pc < va + sz and (info & 0xF) == 2:
                                fn = name; break
                        hits.append((fn, pc, targets[tgt], i, o))
                    break
    return hits

def main():
    dd = open(DONOR, "rb").read()
    dsec = elf_sections(dd)
    dsyms = elf_symtab(dd, dsec)
    dloads = load_pt(dd)
    print("donor syms:", len(dsyms))
    targets = {}
    for nm in ("init_mm", "tasklist_lock", "__set_fixmap"):
        if nm in dsyms:
            targets[dsyms[nm][0]] = nm
            print("donor", nm, hex(dsyms[nm][0]), "size", hex(dsyms[nm][1]))
    # 1) donor init_mm template — relocatable kernel: file bytes are zero,
    #    the self-pair lives in donor .rela.dyn
    if "init_mm" in dsyms:
        a = dsyms["init_mm"][0]
        # donor rela scan for self pairs inside init_mm
        rela_sec = None
        for nm2, (t2, a2, o2, s2, l2, e2) in dsec.items():
            if nm2 == ".rela.dyn": rela_sec = (a2, o2, s2)
        mmlist_off = None
        if rela_sec:
            a2, o2, s2 = rela_sec
            for j in range(s2 // 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", dd, o2 + j * 24)
                if a <= r_off < a + 0x400 and (r_add & 0xFFFFFFFFFFFFFFFF) == r_off:
                    mmlist_off = r_off - a
                    break
        print("donor init_mm", hex(a), "mmlist self-pair at +", hex(mmlist_off) if mmlist_off is not None else "?")
        json.dump({"donor_init_mm": a, "mmlist_off": mmlist_off},
                  open("dumps/donor_initmm_tpl.json", "w"))
    # 2) donor refs to tasklist_lock / init_mm (adrp-able data) + __set_fixmap (BL)
    t2 = {a: n for a, n in targets.items() if n in ("tasklist_lock", "__set_fixmap", "init_mm")}
    hits = scan_text_refs(dd, dloads, dsyms, t2, window=48)
    anchors = {}
    for fn, pc, nm, i, o in hits:
        anchors.setdefault(nm, {})
        if fn and fn not in anchors[nm]:
            anchors[nm][fn] = (pc, o, i)
    for nm, d in anchors.items():
        print("anchors for", nm, ":", len(d))
    # __set_fixmap: donor BL callers
    bl_anchors = {}
    sf = dsyms.get("__set_fixmap")
    if sf:
        sfa = sf[0]
        for v, fsz, off, fl in dloads:
            if not (fl & 1): continue
            n = fsz // 4
            for k in range(n):
                insn = struct.unpack_from("<I", dd, off + k * 4)[0]
                if (insn >> 26) == 0x25:
                    imm = insn & 0x3FFFFFF
                    if imm & (1 << 25): imm -= 1 << 26
                    tgt = v + k * 4 + (imm << 2)
                    if tgt == sfa:
                        pc = v + k * 4
                        fn = None
                        for name, (va, sz, info, shndx) in dsyms.items():
                            if (info & 0xF) == 2 and sz and va <= pc < va + sz:
                                fn = name; break
                        if fn: bl_anchors.setdefault(fn, []).append(pc)
        print("__set_fixmap donor BL callers:", list(bl_anchors)[:10], "n=", len(bl_anchors))

    # ---- phase 2: vendor port (majority vote) ----
    vd = open(VENDOR, "rb").read()
    vsec = elf_sections(vd)
    vsyms = elf_symtab(vd, vsec)
    # vendor text = .kernel + .kernel2 (this reconstructed ELF has custom sections)
    tsections = [(nm, v) for nm, v in vsec.items() if nm in (".kernel", ".kernel2")]
    # build [va->file off] mapping per section for code scanning
    def vendor_scan(func_va, func_size):
        """scan a function body in vendor for adrp+add/ldr computed targets"""
        out = []
        for nm, (typ, saddr, soff, ssize, slink, sentsize) in tsections:
            if not (saddr <= func_va < saddr + ssize): continue
            start = func_va - saddr
            n = min(func_size, ssize - start)
            n = n // 4 * 4
            for k in range(0, max(0, n - 4 * 40), 4):
                pc = func_va + k
                o = soff + start + k
                insn = struct.unpack_from("<I", vd, o)[0]
                at = adrp_target(insn, pc)
                if not at: continue
                page, rd = at
                for j in range(1, 40):
                    insn2 = struct.unpack_from("<I", vd, o + j * 4)[0]
                    r = add_imm(insn2)
                    if r and r[1] == rd:
                        out.append((pc, page + r[2])); break
                    r2 = ldr_imm12(insn2)
                    if r2 and r2[1] == rd:
                        out.append((pc, page + r2[2])); break
        return out

    from collections import Counter
    results = {}
    for target_name, anc in anchors.items():
        votes = Counter(); per_fn = {}
        for fn, (dpc, doff, di) in anc.items():
            if fn not in vsyms: continue
            fva, fsz, finfo, fshndx = vsyms[fn]
            if (finfo & 0xF) != 2: continue
            fsz = fsz or 0x600
            hits2 = vendor_scan(fva, min(fsz, 0x2000))
            if not hits2: continue
            dstart = dsyms[fn][0]
            drel = (dpc - dstart) // 4
            best = min(hits2, key=lambda t: abs(((t[0] - fva) // 4) - drel))
            votes[best[1]] += 1
            per_fn[fn] = hex(best[1])
        print("VENDOR VOTE for", target_name, ":", votes.most_common(5))
        results[target_name] = [(hex(a), c) for a, c in votes.most_common(10)]
        json.dump({"votes": [(hex(a), c) for a, c in votes.most_common(10)], "per_fn": per_fn},
                  open("dumps/vendor_vote_%s.json" % target_name, "w"))
    # __set_fixmap vendor: BL votes from same-name callers
    if bl_anchors:
        sf_votes = Counter(); sf_per = {}
        for fn, pcs in bl_anchors.items():
            if fn not in vsyms: continue
            fva, fsz, finfo, fshndx = vsyms[fn]
            if (finfo & 0xF) != 2: continue
            fsz = fsz or 0x600
            for nm2, (t2, saddr, soff, ssize, slink2, e2) in vsec.items():
                if nm2 not in (".kernel", ".kernel2"): continue
                if not (saddr <= fva < saddr + ssize): continue
                start = fva - saddr
                n = min(fsz, ssize - start)
                for k in range(0, n - 4, 4):
                    o = soff + start + k
                    insn = struct.unpack_from("<I", vd, o)[0]
                    if (insn >> 26) == 0x25:
                        imm = insn & 0x3FFFFFF
                        if imm & (1 << 25): imm -= 1 << 26
                        tgt = fva + k + (imm << 2)
                        dstart = dsyms[fn][0]
                        for dpc in pcs:
                            if abs((fva + k) - fva - 0) < 0 and False: pass
                        # count all callees, filter later by majority
                        sf_votes[tgt] += 1
                        sf_per.setdefault(fn, set()).add(hex(tgt))
        # true __set_fixmap = callee common across most callers
        ncallers = len(sf_per)
        cand = Counter()
        for fn, tgts in sf_per.items():
            for t in tgts: cand[t] += 1
        print("__set_fixmap vendor BL cross-caller consensus:", cand.most_common(5), "callers=", ncallers)
        results["__set_fixmap_bl"] = cand.most_common(10) and [(hex(a), c) for a, c in cand.most_common(10)]
    json.dump(results, open("dumps/und_gap3_results.json", "w"))
    print("saved dumps/und_gap3_results.json")

if __name__ == "__main__":
    main()
