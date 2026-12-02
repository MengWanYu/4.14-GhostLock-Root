#!/usr/bin/env python3
"""Build a tiny ext2 image whose single file carries a security.selinux xattr.

Why: on this ROM the module loader's LSM check is
    avc_has_perm(current_sid(), <inode sid>, SECCLASS_SYSTEM, MODULE_LOAD)
so `insmod` only works for files labelled system_file / vendor_file - and those
live on read-only verity partitions.  ext2/ext4 have no genfscon entry, so a
loop-mounted image is labelled from its own inodes when it is mounted with the
`seclabel` option (SECURITY_FS_USE_XATTR).  That lets us smuggle an image file
in with the label we need.

Layout (block size 4096, one block group, no journal, no extents, no csum):
    0        superblock (at byte 1024)      1  group descriptors
    2        block bitmap                   3  inode bitmap
    4..5     inode table (16 x 128 B)       next  root dir
    next     indirect block (only if payload > 12 blocks)
    next..   payload blocks                 last  xattr block

Usage:  python tools/mk_ext2_xattr.py <payload> <out.img> [name] [label]
        python tools/mk_ext2_xattr.py --verify <out.img> [name]
"""
import struct
import sys

BS = 4096
INODE_SIZE = 128
INODES = 32
GD_BLOCK = 1
BBLOCK_BLOCK = 2
IBLOCK_BLOCK = 3
ITABLE_BLOCK = 4
ITABLE_BLOCKS = (INODES * INODE_SIZE + BS - 1) // BS
XATTR_MAGIC = 0xEA020000
XATTR_INDEX_SECURITY = 6
S_IFREG = 0o100000
S_IFDIR = 0o040000


def mk_inode(mode, size, links, block_ptrs, file_acl=0, used_blocks=0):
    ino = bytearray(INODE_SIZE)
    struct.pack_into('<H', ino, 0x00, mode)
    struct.pack_into('<H', ino, 0x02, 0)             # uid
    struct.pack_into('<I', ino, 0x04, size)
    struct.pack_into('<I', ino, 0x08, 0)             # atime
    struct.pack_into('<I', ino, 0x0C, 0)             # ctime
    struct.pack_into('<I', ino, 0x10, 0)             # mtime
    struct.pack_into('<I', ino, 0x14, 0)             # dtime
    struct.pack_into('<H', ino, 0x18, 0)             # gid
    struct.pack_into('<H', ino, 0x1A, links)
    struct.pack_into('<I', ino, 0x1C, used_blocks * (BS // 512))
    struct.pack_into('<I', ino, 0x20, 0)             # i_flags: no EXTENTS_FL
    struct.pack_into('<I', ino, 0x24, 0)             # osd1
    for i in range(15):
        struct.pack_into('<I', ino, 0x28 + 4 * i, block_ptrs[i] if i < len(block_ptrs) else 0)
    struct.pack_into('<I', ino, 0x64, 0)             # generation
    struct.pack_into('<I', ino, 0x68, file_acl)      # i_file_acl -> xattr block
    struct.pack_into('<I', ino, 0x6C, 0)             # i_fsize (only for non-regular)
    return ino


def build(payload, name, label):
    name = name.encode()
    label = label.encode()
    nblk = (len(payload) + BS - 1) // BS
    ind_ptrs = BS // 4                                # 1024 pointers per block
    if nblk > 12 + ind_ptrs + ind_ptrs * ind_ptrs:
        raise SystemExit('payload too large for double-indirect layout: %d blocks' % nblk)
    indirect = nblk > 12
    dindirect = nblk > 12 + ind_ptrs                  # needs ptrs[13]
    root_dir_block = ITABLE_BLOCK + ITABLE_BLOCKS
    ind_block = root_dir_block + 1
    dbl_block = ind_block + 1                         # level-1 of double indirect
    n_dbl_l2 = (nblk - 12 - ind_ptrs + ind_ptrs - 1) // ind_ptrs if dindirect else 0
    cur = dbl_block + 1
    dbl_l2_blocks = list(range(cur, cur + n_dbl_l2))
    cur += n_dbl_l2
    data_blocks = list(range(cur, cur + nblk))
    xattr_block = cur + nblk
    nblocks = xattr_block + 1
    while nblocks % 8:
        nblocks += 1
    meta_blocks = (1 if indirect else 0) + (1 if dindirect else 0) + n_dbl_l2

    img = bytearray(nblocks * BS)

    # ---- superblock (offset 1024)
    sb = bytearray(1024)
    struct.pack_into('<I', sb, 0x00, INODES)
    struct.pack_into('<I', sb, 0x04, nblocks)
    struct.pack_into('<I', sb, 0x08, 0)
    struct.pack_into('<I', sb, 0x0C, nblocks - (xattr_block + 1))
    struct.pack_into('<I', sb, 0x10, INODES - 11)
    struct.pack_into('<I', sb, 0x14, 0)              # first_data_block (bs>1024)
    struct.pack_into('<I', sb, 0x18, 2)              # 1024 << 2 == 4096
    struct.pack_into('<I', sb, 0x1C, 2)
    struct.pack_into('<I', sb, 0x20, nblocks)
    struct.pack_into('<I', sb, 0x24, nblocks)
    struct.pack_into('<I', sb, 0x28, INODES)
    struct.pack_into('<I', sb, 0x2C, 0)              # mtime
    struct.pack_into('<I', sb, 0x30, 0)              # wtime
    struct.pack_into('<H', sb, 0x34, 0)              # mnt_count
    struct.pack_into('<h', sb, 0x36, -1)             # max_mnt_count
    struct.pack_into('<H', sb, 0x38, 0xEF53)         # magic
    struct.pack_into('<H', sb, 0x3A, 1)              # state: clean
    struct.pack_into('<H', sb, 0x3C, 1)              # errors: continue
    struct.pack_into('<H', sb, 0x3E, 0)              # minor_rev
    struct.pack_into('<I', sb, 0x40, 0)              # lastcheck
    struct.pack_into('<I', sb, 0x44, 0)              # checkinterval
    struct.pack_into('<I', sb, 0x48, 0)              # creator_os: linux
    struct.pack_into('<I', sb, 0x4C, 1)              # rev_level: dynamic
    struct.pack_into('<H', sb, 0x50, 0)              # def_resuid
    struct.pack_into('<H', sb, 0x52, 0)              # def_resgid
    struct.pack_into('<I', sb, 0x54, 11)             # first_ino
    struct.pack_into('<H', sb, 0x58, INODE_SIZE)
    struct.pack_into('<H', sb, 0x5A, 0)              # block_group_nr
    struct.pack_into('<I', sb, 0x5C, 0x8)            # compat: EXT_ATTR
    struct.pack_into('<I', sb, 0x60, 0)              # incompat: none
    struct.pack_into('<I', sb, 0x64, 0)              # ro_compat: none
    img[1024:1024 + 1024] = sb

    # ---- group descriptor
    gd = bytearray(32)
    struct.pack_into('<I', gd, 0x00, BBLOCK_BLOCK)
    struct.pack_into('<I', gd, 0x04, IBLOCK_BLOCK)
    struct.pack_into('<I', gd, 0x08, ITABLE_BLOCK)
    struct.pack_into('<H', gd, 0x0C, nblocks - (xattr_block + 1))
    struct.pack_into('<H', gd, 0x0E, INODES - 11)
    struct.pack_into('<H', gd, 0x10, 1)              # used_dirs
    img[GD_BLOCK * BS:GD_BLOCK * BS + 32] = gd

    # ---- bitmaps
    bb = bytearray(BS)
    for b in range(xattr_block + 1):
        bb[b // 8] |= 1 << (b % 8)
    img[BBLOCK_BLOCK * BS:BBLOCK_BLOCK * BS + BS] = bb
    ib = bytearray(BS)
    for i in range(11):                              # inodes 1..11 used
        ib[i // 8] |= 1 << (i % 8)
    img[IBLOCK_BLOCK * BS:IBLOCK_BLOCK * BS + BS] = ib

    # ---- root directory
    d = bytearray(BS)
    struct.pack_into('<IHBB', d, 0, 2, 12, 1, 2)     # ".", inode 2
    struct.pack_into('<IHBB', d, 12, 2, 12, 2, 2)    # ".."
    reclen = BS - 24
    struct.pack_into('<IHBB', d, 24, 11, reclen, len(name), 1)
    d[32:32 + len(name)] = name
    img[root_dir_block * BS:root_dir_block * BS + BS] = d

    # ---- payload
    for i, blk in enumerate(data_blocks):
        chunk = payload[i * BS:(i + 1) * BS]
        img[blk * BS:blk * BS + len(chunk)] = chunk
    if indirect:
        ind = bytearray(BS)
        for i, blk in enumerate(data_blocks[12:12 + ind_ptrs]):
            struct.pack_into('<I', ind, 4 * i, blk)
        img[ind_block * BS:ind_block * BS + BS] = ind
    if dindirect:
        # level-1 block: pointers to the level-2 blocks
        dbl = bytearray(BS)
        for i, blk in enumerate(dbl_l2_blocks):
            struct.pack_into('<I', dbl, 4 * i, blk)
        img[dbl_block * BS:dbl_block * BS + BS] = dbl
        # level-2 blocks: pointers to the payload blocks
        rest = data_blocks[12 + ind_ptrs:]
        for j in range(0, len(rest), ind_ptrs):
            l2 = bytearray(BS)
            for i, blk in enumerate(rest[j:j + ind_ptrs]):
                struct.pack_into('<I', l2, 4 * i, blk)
            img[dbl_l2_blocks[j // ind_ptrs] * BS:dbl_l2_blocks[j // ind_ptrs] * BS + BS] = l2

    # ---- inodes
    it = ITABLE_BLOCK * BS
    img[it + 1 * INODE_SIZE:it + 2 * INODE_SIZE] = mk_inode(
        S_IFDIR | 0o755, BS, 3, [root_dir_block], 0, 2)
    ptrs = data_blocks[:12]
    if indirect:
        ptrs.append(ind_block)
        if dindirect:
            ptrs.append(dbl_block)
    img[it + 10 * INODE_SIZE:it + 11 * INODE_SIZE] = mk_inode(
        S_IFREG | 0o644, len(payload), 1, ptrs, xattr_block,
        len(data_blocks) + meta_blocks)

    # ---- xattr block
    xb = bytearray(BS)
    struct.pack_into('<IIII', xb, 0, XATTR_MAGIC, 1, 1, 0)
    vlen = len(label)
    # ext4 checks the padded value size against the space left, so the value
    # area must start on a 4-byte boundary, not flush with the block end.
    voffs = BS - ((vlen + 3) & ~3)
    struct.pack_into('<BBHIII', xb, 32, len(b"selinux"), XATTR_INDEX_SECURITY,
                     voffs, 0, vlen, 0)
    xb[32 + 16:32 + 16 + len(b"selinux")] = b"selinux"
    xb[voffs:voffs + vlen] = label
    img[xattr_block * BS:xattr_block * BS + BS] = xb
    return bytes(img), dict(nblocks=nblocks, data_blocks=data_blocks,
                            xattr_block=xattr_block, indirect=indirect,
                            dindirect=dindirect, meta_blocks=meta_blocks)


def verify(path, name):
    img = open(path, 'rb').read()
    sb = img[1024:2048]
    magic = struct.unpack_from('<H', sb, 0x38)[0]
    nblocks = struct.unpack_from('<I', sb, 0x04)[0]
    logbs = struct.unpack_from('<I', sb, 0x18)[0]
    assert magic == 0xEF53, 'bad magic %#x' % magic
    assert (1024 << logbs) == BS, 'block size mismatch'
    assert len(img) >= nblocks * BS, 'image truncated'
    ino = img[ITABLE_BLOCK * BS + 10 * INODE_SIZE:][:INODE_SIZE]
    mode = struct.unpack_from('<H', ino, 0)[0]
    size = struct.unpack_from('<I', ino, 0x04)[0]
    acl = struct.unpack_from('<I', ino, 0x68)[0]
    assert mode == (S_IFREG | 0o644), 'mode %#o' % mode
    # read the payload back through the block map
    ptrs = [struct.unpack_from('<I', ino, 0x28 + 4 * i)[0] for i in range(15)]
    blocks = [b for b in ptrs[:12] if b]
    if ptrs[12]:
        ind = img[ptrs[12] * BS:(ptrs[12] + 1) * BS]
        for i in range(BS // 4):
            b = struct.unpack_from('<I', ind, 4 * i)[0]
            if not b:
                break
            blocks.append(b)
    if ptrs[13]:
        dbl = img[ptrs[13] * BS:(ptrs[13] + 1) * BS]
        for i in range(BS // 4):
            l2no = struct.unpack_from('<I', dbl, 4 * i)[0]
            if not l2no:
                break
            l2 = img[l2no * BS:(l2no + 1) * BS]
            for j in range(BS // 4):
                b = struct.unpack_from('<I', l2, 4 * j)[0]
                if not b:
                    break
                blocks.append(b)
    data = b''.join(img[b * BS:(b + 1) * BS] for b in blocks)[:size]
    # xattr
    xb = img[acl * BS:(acl + 1) * BS]
    m, ref, nblk_hdr, h = struct.unpack_from('<IIII', xb, 0)
    assert m == XATTR_MAGIC, 'xattr magic'
    nl, ni, offs, vinum, vsize, vh = struct.unpack_from('<BBHIII', xb, 32)
    xname = xb[48:48 + nl]
    value = xb[offs:offs + vsize]
    return dict(size=size, data=data, xattr=(xname, ni, value), nblocks=nblocks)


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == '--verify':
        info = verify(sys.argv[2], (sys.argv[3] if len(sys.argv) > 3 else 'hello.ko'))
        print('ok nblocks=%d size=%d xattr=%s/%d=%s' % (
            info['nblocks'], info['size'], info['xattr'][0].decode(),
            info['xattr'][1], info['xattr'][2].decode()))
        return 0
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    payload = open(sys.argv[1], 'rb').read()
    name = sys.argv[3] if len(sys.argv) > 3 else 'hello.ko'
    label = sys.argv[4] if len(sys.argv) > 4 else 'u:object_r:system_file:s0'
    img, meta = build(payload, name, label)
    open(sys.argv[2], 'wb').write(img)
    info = verify(sys.argv[2], name)
    assert info['data'] == payload, 'payload round-trip mismatch'
    print('built %s blocks=%d payload=%dB indirect=%s dindirect=%s xattr=%s=%s' % (
        sys.argv[2], meta['nblocks'], len(payload), meta['indirect'],
        meta['dindirect'], info['xattr'][0].decode(),
        info['xattr'][2].decode()))
    return 0


if __name__ == '__main__':
    sys.exit(main())
