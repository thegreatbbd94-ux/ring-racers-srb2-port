#!/usr/bin/env python3
"""Fetches QEMU built for Android (bionic) from the Termux package repository and installs it into the app project.

    python3 scripts/fetch_qemu_engine.py [--abi arm64-v8a|x86_64] [--guests aarch64,x86_64] [--cache DIR]

What it does
  1. Downloads qemu-system-<guest>-headless, qemu-common and their whole dependency tree (SHA-256 verified against the repo index).
  2. Reads the ELF dynamic sections to find the *exact* set of shared libraries the executables need (transitively).
  3. Installs them as app/src/main/jniLibs/<abi>/lib*.so. Android only extracts/executes files named lib*.so, so
     libraries whose DT_NEEDED name is versioned (libz.so.1) are shipped under a mangled name (libz_so_1.so) and listed in
     app/src/main/assets/qemu-libs-<abi>.map; the app recreates the original names as symlinks at runtime.
     The executables are NOT modified. The only edit is one path string in libslirp.so (see patch_slirp below).
  4. Copies the BIOS/VGA ROMs and keymaps QEMU needs to app/src/main/assets/qemu-share/.
  5. Writes app/src/main/assets/qemu-licenses.txt (package names, versions, source locations).

QEMU and its libraries are free software under their own licences (mostly GPL/LGPL); if you distribute the APK you must
offer the corresponding source (see qemu-licenses.txt).
"""
import argparse, hashlib, io, lzma, os, re, shutil, struct, sys, tarfile, urllib.request

REPO = "https://packages.termux.dev/apt/termux-main/"
TERMUX_ARCH = {"arm64-v8a": "aarch64", "x86_64": "x86_64"}
GUEST_PKG = {"aarch64": "qemu-system-aarch64-headless", "x86_64": "qemu-system-x86-64-headless",
             "arm": "qemu-system-arm-headless", "i386": "qemu-system-i386-headless"}
PREFIX = "data/data/com.termux/files/usr/"
# Provided by the Android system itself — never bundled.
SYSTEM_LIBS = {"libc.so", "libm.so", "libdl.so", "liblog.so", "libandroid.so", "libstdc++.so", "libz.so", "libEGL.so", "libGLESv1_CM.so",
               "libGLESv2.so", "libGLESv3.so", "libvulkan.so", "libOpenSLES.so", "libnativewindow.so", "libjnigraphics.so", "libmediandk.so",
               "libandroid_runtime.so", "ld-android.so"}
SHARE_FILES = ["bios-256k.bin", "bios.bin", "kvmvapic.bin", "linuxboot.bin", "linuxboot_dma.bin", "multiboot_dma.bin", "pvh.bin",
               "efi-virtio.rom", "efi-e1000.rom", "pxe-virtio.rom", "pxe-e1000.rom"]
SHARE_GLOBS = [r"vgabios.*\.bin"]


def fetch(url, dest, sha256=None):
    if os.path.exists(dest) and (sha256 is None or hashlib.sha256(open(dest, "rb").read()).hexdigest() == sha256):
        return
    print("  downloading", os.path.basename(dest))
    urllib.request.urlretrieve(url, dest + ".part")
    if sha256 and hashlib.sha256(open(dest + ".part", "rb").read()).hexdigest() != sha256:
        os.remove(dest + ".part"); sys.exit("SHA-256 mismatch for " + url)
    os.replace(dest + ".part", dest)


def parse_index(text):
    pk = {}
    for blk in text.split("\n\n"):
        d = {}
        for line in blk.split("\n"):
            if ": " in line and not line.startswith(" "):
                k, v = line.split(": ", 1); d[k] = v
        if "Package" in d: pk[d["Package"]] = d
    return pk


def closure(pk, roots):
    seen, stack = [], list(roots)
    while stack:
        n = stack.pop()
        if n in seen: continue
        if n not in pk: print("  note: dependency not in repo:", n); continue
        seen.append(n)
        for dep in pk[n].get("Depends", "").split(","):
            dep = re.sub(r"\s*\(.*\)", "", dep.strip().split("|")[0].strip())
            if dep: stack.append(dep)
    return seen


def extract_deb(path, root):
    data = open(path, "rb").read()
    assert data[:8] == b"!<arch>\n", path
    pos = 8
    while pos < len(data):
        name = data[pos:pos + 16].decode().strip(); size = int(data[pos + 48:pos + 58]); body = data[pos + 60:pos + 60 + size]
        pos += 60 + size + (size & 1)
        if name.startswith("data.tar"):
            with tarfile.open(fileobj=io.BytesIO(body), mode="r:*") as t:
                for m in t.getmembers():
                    # confine to root (no absolute paths / traversal)
                    target = os.path.normpath(os.path.join(root, m.name))
                    if not target.startswith(os.path.abspath(root) + os.sep): continue
                    t.extract(m, root, filter="tar") if sys.version_info >= (3, 12) else t.extract(m, root)
            return
    sys.exit("no data.tar in " + path)


def elf_dynamic(path):
    """Returns (needed list, soname or None, e_machine) of an ELF64 little-endian file."""
    with open(path, "rb") as f:
        h = f.read(64)
        if h[:4] != b"\x7fELF" or h[4] != 2 or h[5] != 1: raise ValueError("not ELF64 LE: " + path)
        machine = struct.unpack_from("<H", h, 18)[0]
        phoff, = struct.unpack_from("<Q", h, 32); phentsize, phnum = struct.unpack_from("<HH", h, 54)
        loads, dyn = [], None
        for i in range(phnum):
            f.seek(phoff + i * phentsize); ph = f.read(phentsize)
            ptype, _, off, vaddr, _, filesz = struct.unpack_from("<IIQQQQ", ph, 0)
            if ptype == 1: loads.append((vaddr, off, filesz))
            elif ptype == 2: dyn = (off, filesz)
        if dyn is None: return [], None, machine
        f.seek(dyn[0]); d = f.read(dyn[1])
        needed_off, strtab, soname_off = [], None, None
        for i in range(0, len(d), 16):
            tag, val = struct.unpack_from("<qQ", d, i)
            if tag == 0: break
            if tag == 1: needed_off.append(val)
            elif tag == 5: strtab = val
            elif tag == 14: soname_off = val
        st_file = next(off + (strtab - va) for va, off, sz in loads if va <= strtab < va + sz)
        def s(o):
            f.seek(st_file + o); b = b""
            while True:
                c = f.read(1)
                if c in (b"", b"\0"): break
                b += c
            return b.decode()
        return [s(o) for o in needed_off], (s(soname_off) if soname_off is not None else None), machine


def patch_slirp(path):
    """libslirp (QEMU user-mode networking) reads the host's DNS servers from a hard-coded Termux path that can't exist in our
    app. Replace that string, in place and with the same length, by the relative path ./resolv.conf; QEMU is started with
    the VM's runtime directory as its working directory and the app writes the device's DNS servers there."""
    old = b"/data/data/com.termux/files/usr/etc/resolv.conf\0"
    new = b"./resolv.conf\0".ljust(len(old), b"\0")
    data = open(path, "rb").read()
    if data.count(old) != 1: sys.exit("expected exactly one resolv.conf path in " + path)
    open(path, "wb").write(data.replace(old, new))
    assert old not in open(path, "rb").read() and b"./resolv.conf\0" in open(path, "rb").read()
    print("  patched libslirp.so: resolv.conf path -> ./resolv.conf")


def packaged_name(needed):
    return needed if needed.endswith(".so") else re.sub(r"\.so\.", "_so_", needed) + ".so"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--abi", default="arm64-v8a", choices=list(TERMUX_ARCH))
    ap.add_argument("--guests", default="aarch64,x86_64", help="comma list of qemu-system targets: aarch64,x86_64,arm,i386")
    ap.add_argument("--cache", default=os.path.expanduser("~/.cache/firmware-booter-qemu"))
    ap.add_argument("--project", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    a = ap.parse_args()
    proj = os.path.abspath(a.project); arch = TERMUX_ARCH[a.abi]; guests = a.guests.split(",")
    cache = os.path.join(a.cache, arch); os.makedirs(os.path.join(cache, "debs"), exist_ok=True)

    print("Reading Termux package index (%s)" % arch)
    idx = os.path.join(cache, "Packages")
    urllib.request.urlretrieve(REPO + "dists/stable/main/binary-%s/Packages" % arch, idx)
    pk = parse_index(open(idx).read())
    roots = [GUEST_PKG[g] for g in guests] + ["qemu-common"]
    pkgs = closure(pk, roots)
    print("%d packages, %.0f MiB to download" % (len(pkgs), sum(int(pk[p]["Size"]) for p in pkgs) / 2**20))

    root = os.path.join(cache, "root"); shutil.rmtree(root, ignore_errors=True); os.makedirs(root)
    for p in pkgs:
        fn = os.path.join(cache, "debs", os.path.basename(pk[p]["Filename"]))
        fetch(REPO + pk[p]["Filename"], fn, pk[p].get("SHA256"))
        extract_deb(fn, root)
    usr = os.path.join(root, PREFIX)
    libdir = os.path.join(usr, "lib")

    # ---- executables
    out_libs = os.path.join(proj, "app/src/main/jniLibs", a.abi)
    shutil.rmtree(out_libs, ignore_errors=True); os.makedirs(out_libs)
    want_machine = {"aarch64": 183, "x86_64": 62}[arch]
    todo, installed, mapping = [], {}, {}
    for g in guests:
        src = os.path.join(usr, "bin", "qemu-system-" + g)
        if not os.path.exists(src): sys.exit("missing " + src)
        shutil.copy2(src, os.path.join(out_libs, "libqemu-system-%s.so" % g))
        todo.append(src)
        print("  executable: libqemu-system-%s.so (%d KiB)" % (g, os.path.getsize(src) // 1024))

    # ---- transitive library closure
    while todo:
        f = todo.pop()
        needed, soname, machine = elf_dynamic(f)
        if machine != want_machine: sys.exit("%s has ELF machine %d, expected %d" % (f, machine, want_machine))
        for n in needed:
            if n in installed or n in SYSTEM_LIBS: continue
            real = os.path.realpath(os.path.join(libdir, n))
            if not os.path.isfile(real): sys.exit("unresolved dependency %s (needed by %s)" % (n, os.path.basename(f)))
            pn = packaged_name(n)
            shutil.copy2(real, os.path.join(out_libs, pn))
            installed[n] = pn
            if pn != n: mapping[n] = pn
            todo.append(real)
    slirp = os.path.join(out_libs, "libslirp.so")
    if os.path.exists(slirp): patch_slirp(slirp)
    total = sum(os.path.getsize(os.path.join(out_libs, x)) for x in os.listdir(out_libs))
    print("  %d shared libraries bundled, %.1f MiB uncompressed" % (len(installed), total / 2**20))

    assets = os.path.join(proj, "app/src/main/assets"); os.makedirs(assets, exist_ok=True)
    with open(os.path.join(assets, "qemu-libs-%s.map" % a.abi), "w") as m:
        for k, v in sorted(mapping.items()): m.write("%s\t%s\n" % (k, v))

    # ---- data files (-L directory)
    share_src = os.path.join(usr, "share/qemu"); share = os.path.join(assets, "qemu-share")
    shutil.rmtree(share, ignore_errors=True); os.makedirs(share)
    for fn in sorted(os.listdir(share_src)):
        if fn in SHARE_FILES or any(re.fullmatch(g, fn) for g in SHARE_GLOBS):
            shutil.copy2(os.path.realpath(os.path.join(share_src, fn)), os.path.join(share, fn))
    if os.path.isdir(os.path.join(share_src, "keymaps")): shutil.copytree(os.path.join(share_src, "keymaps"), os.path.join(share, "keymaps"), symlinks=False)
    print("  qemu-share: %d files, %.1f MiB" % (sum(len(f) for _, _, f in os.walk(share)), sum(os.path.getsize(os.path.join(d, x)) for d, _, f in os.walk(share) for x in f) / 2**20))

    with open(os.path.join(assets, "qemu-licenses.txt"), "w") as lic:
        lic.write("QEMU and the libraries below were downloaded unmodified from %s (built by the Termux project).\n"
                  "They are free software under their own licences (QEMU: GPL-2.0; most libraries LGPL/GPL/MIT/BSD).\n"
                  "Corresponding source: https://github.com/termux/termux-packages (build recipes) and the upstream projects.\n\nPackages:\n" % REPO)
        for p in sorted(pkgs): lic.write("  %s %s  %s\n" % (p, pk[p].get("Version", ""), pk[p].get("Homepage", "")))
    print("Installed into", proj)


if __name__ == "__main__":
    main()
