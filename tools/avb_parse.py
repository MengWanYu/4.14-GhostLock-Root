#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Parse an AVB0 vbmeta image (big-endian structs) and print its descriptors."""
import struct
import sys

HDR = struct.Struct(">4sIIQQI" + "13Q" + "II" + "48s80s")
HDR_FIELDS = (
    "magic version_major version_minor auth_block_size aux_block_size "
    "algorithm_type hash_offset hash_size signature_offset signature_size "
    "public_key_offset public_key_size public_key_metadata_offset "
    "public_key_metadata_size descriptors_offset descriptors_size "
    "rollback_index flags rollback_index_location release_string reserved"
).split()

TAG_HASHTREE = 1
TAG_KERNEL_CMDLINE = 3


def parse(path):
    data = open(path, "rb").read()
    hdr = dict(zip(HDR_FIELDS, HDR.unpack_from(data, 0)))
    release = hdr["release_string"].split(bytes([0]))[0]
    print(f"file={path} size={len(data)} magic={hdr['magic']!r} "
          f"avb={hdr['version_major']}.{hdr['version_minor']} "
          f"flags={hdr['flags']:#x} release={release!r}")

    off = hdr["descriptors_offset"]
    end = off + hdr["descriptors_size"]
    while off < end:
        tag, n = struct.unpack_from(">QQ", data, off)
        body = data[off + 16:off + 16 + n]
        if tag == TAG_HASHTREE:
            (ver, image_size, tree_off, tree_sz, dbs, hbs, fec_roots,
             fec_off, fec_sz) = struct.unpack_from(">IQQQIIIIQ", body, 0)
            alg = body[56:88].split(bytes([0]))[0].decode()
            salt_len = struct.unpack_from(">I", body, 88)[0]
            salt = body[92:92 + salt_len]
            p = 92 + salt_len
            root_len = struct.unpack_from(">I", body, p)[0]
            root = body[p + 4:p + 4 + root_len]
            p += 4 + root_len
            flags = struct.unpack_from(">I", body, p)[0]
            name_len = struct.unpack_from(">I", body, p + 4)[0]
            name = body[p + 8:p + 8 + name_len].split(bytes([0]))[0]
            print(f"\n[hashtree] partition={name.decode()} dm_verity_version={ver}")
            print(f"  image_size={image_size} (0x{image_size:x})")
            print(f"  tree_offset={tree_off} (0x{tree_off:x}) tree_size={tree_sz} (0x{tree_sz:x})")
            print(f"  data_block={dbs} hash_block={hbs} fec_roots={fec_roots} "
                  f"fec_offset={fec_off:#x} fec_size={fec_sz:#x} flags={flags}")
            print(f"  alg={alg} salt_len={salt_len} salt={salt.hex()}")
            print(f"  root_digest={root.hex()}")
        elif tag == TAG_KERNEL_CMDLINE:
            print(f"\n[kernel_cmdline] {body.rstrip(bytes([0]))!r}")
        else:
            print(f"\n[desc tag={tag}] len={n}")
        off += 16 + n
    return 0


if __name__ == "__main__":
    sys.exit(parse(sys.argv[1]))
