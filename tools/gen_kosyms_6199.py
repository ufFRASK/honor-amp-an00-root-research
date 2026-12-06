#!/usr/bin/env python3
"""Generate a ko-syms table for the AMP-AN00 6.1.99 kernel.

The table maps a module's undefined symbol name to its link-time VA; ko_patch
adds the boot slide on device.  The 6.12 table cannot be reused directly:
6.12 GKI is built with CONFIG_MEM_ALLOC_PROFILING, so its modules reference
__kmalloc_noprof / kmem_cache_alloc_noprof-style names that do not exist in
6.1.  This script starts from the 6.12 name list, keeps every name present in
the 6.1.99 kallsyms dump, and adds the 6.1 spellings of those helpers.

usage: gen_kosyms_6199.py --kallsyms KALLSYMS --base KO_SYMS_6.12.txt
                          [--out PATH] [--ko kernelsu.ko]
"""
import argparse
import re
import struct
import sys

RELEASE = '6.1.99-android14-11-g5859fbdbad8c'

# 6.1 spellings of helpers whose 6.12 names carry the _noprof suffix, plus the
# list debug helpers (CONFIG_LIST_HARDENED uses the non-_or_report names).
EXTRAS = [
    '__kmalloc', '__kmalloc_node', 'kmalloc_trace', 'kvmalloc_node',
    'kvrealloc', 'vmalloc', 'kmemdup', 'krealloc', '__alloc_pages',
    'strscpy', '__list_add_valid', '__list_del_entry_valid',
    'init_cred', '_printk', 'kallsyms_lookup_name',
]


def load_kallsyms(path):
    m = {}
    with open(path, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            p = line.split()
            if len(p) == 3:
                m[p[2]] = int(p[0], 16)
    return m


def ko_undefined(path):
    """Undefined symbol names of an ELF .ko (best effort, little endian)."""
    data = open(path, 'rb').read()
    if data[:4] != b'\x7fELF' or data[4] != 2:
        return []
    e_shoff, = struct.unpack_from('<Q', data, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', data, 0x3A)
    if not e_shoff or not e_shnum:
        return []
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name, typ, flags, addr, offset, size, link, info, align, entsize = \
            struct.unpack_from('<IIQQQQIIQQ', data, off)
        secs.append({'name': name, 'type': typ, 'offset': offset,
                     'size': size, 'link': link, 'entsize': entsize})
    shstr = secs[e_shstrndx]
    strtab = data[shstr['offset']:shstr['offset'] + shstr['size']]

    def shname(o):
        e = strtab.find(b'\0', o)
        return strtab[o:e].decode('utf-8', 'replace')

    out = []
    for s in secs:
        if shname(s['name']) != '.symtab':
            continue
        st = secs[s['link']]
        strs = data[st['offset']:st['offset'] + st['size']]
        n = s['size'] // (s['entsize'] or 24)
        for i in range(n):
            o = s['offset'] + i * (s['entsize'] or 24)
            nm, info, other, shndx, value, size = \
                struct.unpack_from('<IBBHQQ', data, o)
            if shndx != 0 or info >> 4 == 0:   # undefined only
                continue
            e = strs.find(b'\0', nm)
            name = strs[nm:e].decode('utf-8', 'replace')
            if name:
                out.append(name)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--kallsyms', required=True,
                    help='kallsyms_parsed.txt（vmlinux-to-elf 输出）')
    ap.add_argument('--base', required=True,
                    help='6.12 ko-syms 名称清单（只取符号名，过滤出 6.1.99 存在的）')
    ap.add_argument('--out', default='ko-syms-%s.txt' % RELEASE)
    ap.add_argument('--ko')
    a = ap.parse_args()

    ks = load_kallsyms(a.kallsyms)
    names = []
    with open(a.base, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            names.append(line.split()[0])

    if a.ko:
        want = ko_undefined(a.ko)
        print('ko undefined symbols: %d' % len(want))
        names = want

    ordered, missing = [], []
    for n in names + EXTRAS:
        if n in ordered:
            continue
        if n in ks:
            ordered.append(n)
        elif n in names:
            missing.append(n)

    with open(a.out, 'w', newline='\n', encoding='utf-8') as f:
        f.write('# format: 1\n')
        f.write('# kernel_release: %s\n' % RELEASE)
        f.write('# symbol_count: %d\n' % len(ordered))
        f.write('# note: link-time VAs; ko_patch adds the boot slide; '
                'init_cred is appended by ko_patch\n')
        for n in ordered:
            f.write('%s 0x%016x\n' % (n, ks[n]))

    print('wrote %s (%d symbols)' % (a.out, len(ordered)))
    if missing:
        print('not in 6.1.99 kallsyms (%d, 6.12-only names):' % len(missing))
        for n in missing:
            print('  ' + n)
    return 0


if __name__ == '__main__':
    sys.exit(main())
