#!/usr/bin/env python3
"""Build a USB recovery package for the Hyundai i30 N (PDEN, DAUDIOPLUS_M) head unit:
new firmware + the old bootloader that still accepts unsigned USB flashing + SSH and network ADB always on.

Every package is flashed in a simulator that runs the old bootloader's own updater code before it is handed over."""
import argparse, hashlib, os, re, shutil, struct, subprocess, sys, threading, zipfile, zlib
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from Cryptodome.Cipher import AES

HERE = Path(__file__).resolve().parent
ASSETS = HERE / 'assets'
ASSET_SHA = {'partition.dat': '50970bc11dca68ec751a5303e8fa2de57a10b2eb8d8348dde7a00d1455731c59', 'sshd': '93ae3fa2ed547760050a15281a053c49d1d522af11d98ac4f02eb54020a8cbf5'}

# Bootloaders whose USB updater was analysed: it takes security_force packages with no signature check.
# sha256 of lk.rom -> (name, offset of the updater inside lk.rom). The simulator's hook addresses belong to this exact code,
# so other bootloaders are refused rather than guessed at.
UNLOCKED = {'b379a49b697fd36cf94c75beb248c0ee2ba4ff498258d28b61a978fd55aeccc8': ('PDEN.EUR V126', 0x10598)}

# Both are plain strings inside lk.rom.
KEY, IV = b')1Zorxo^fAhGlh$#', b'aoAkfwk+#1.6G{dE'
# The update_package.zip password is a hash of these build.prop values.
PRODUCT = [('model', 'daudioplus'), ('brand', 'hyundai'), ('name', 'pden_eu'), ('device', 'daudiopluslow_dab_pden_eu'),
           ('board', 'daudio'), ('cpu.abi', 'armeabi-v7a'), ('cpu.abi2', 'armeabi'), ('manufacturer', 'mobis'),
           ('locale.language', 'en'), ('locale.region', 'GB')]

SECTOR, BLOCK = 512, 4096
P2, P2_LEN, P14, P14_LEN = 32800, 884736, 6029664, 1048576          # /system and voice data, in sectors (partition.dat)
EMMC = 7503872 * SECTOR                                             # end of the last partition
WRITE_AT = {'boot.img': 0x4000, 'system.ext4': 0x1004000, 'recovery.img': 0x3f00c000, 'splash.img': 0x40010000}
MAX_SIZE = {'boot.img': 0x1000000, 'system.ext4': P2_LEN * SECTOR, 'recovery.img': 0x1000000, 'splash.img': 0x800000}
IMAGES = ['lk.rom', 'boot.img', 'recovery.img', 'splash.img', 'system.ext4']

HIDE = '/etc/permissions/com.hkmc.software.engineermode.adb_hide.xml'
RULES = '/vendor/bin/iptrules/mobis_iptables.rule'
RULES_LOADER = '/vendor/bin/load_iptrules.sh'
RULES_ANCHOR = '-A DEBUG_IN -p icmp -m conntrack --ctstate NEW -j ACCEPT\n'


class Refuse(Exception):
    pass


def need(ok, msg):
    if not ok:
        raise Refuse(msg)


def say(msg):
    print(msg, flush=True)


def chunks(path, size=1 << 20):
    with open(path, 'rb') as f:
        while b := f.read(size):
            yield b


def digest(path, algo='sha256'):
    h = hashlib.new(algo)
    for b in chunks(path):
        h.update(b)
    return h.hexdigest()


def run(*cmd, ok=(0,), **kw):
    r = subprocess.run([str(c) for c in cmd], stdin=subprocess.DEVNULL, capture_output=True, text=True, errors='replace', **kw)
    need(r.returncode in ok, f'{cmd[0]} failed ({r.returncode}): {(r.stderr or r.stdout).strip()[-400:]}')
    return r.stdout


# ---------------------------------------------------------------- reading a firmware folder

def zip_password():
    h = lambda s: hashlib.sha512(s.encode()).hexdigest().upper()
    return h(h(''.join(f'ro.product.{k}={v}' for k, v in PRODUCT)))[10:38]


class Firmware:
    """A firmware folder as downloaded. Only reads from it; everything is unpacked into `work`."""

    def __init__(self, label, root, work, password):
        self.label, self.root, self.dir = label, Path(root).resolve(), work
        need(self.root.is_dir(), f'{label}: {root} is not a folder')
        work.mkdir(parents=True)
        found = sorted(self.root.glob('DAUDIOPLUS_M/*/*/update/system/update_package.zip'))
        need(len(found) == 1, f'{label}: expected one DAUDIOPLUS_M/<region>/<car>/update/system/update_package.zip in {root}, found {len(found)}')
        self.package, self.vr = found[0], found[0].parents[3] / 'vr.img'
        self.check_manifest([self.package, self.vr])
        m = re.search(r'\[vr\.img\]\s*([0-9A-Fa-f]{32})', (self.package.parent / 'vr.md5').read_text(errors='replace'))
        need(m and digest(self.vr, 'md5') == m[1].lower(), f'{label}: vr.img does not match vr.md5')
        r = subprocess.run(['unzip', '-q', '-o', '-P', password, str(self.package), 'update.zip', '-d', str(work)],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True)
        need(r.returncode == 0, f'{label}: could not unpack update_package.zip; wrong car model, or pass --zip-password ({r.stderr.strip()[-200:]})')
        with zipfile.ZipFile(work / 'update.zip') as z:
            for n in IMAGES + ['romcopy/dram.rom']:
                with z.open(n) as src, open(work / Path(n).name, 'wb') as dst:   # zipfile checks each CRC
                    shutil.copyfileobj(src, dst, 1 << 20)
        (work / 'update.zip').unlink()
        (work / 'vr.img').symlink_to(self.vr)
        self.prop = dict(l.split('=', 1) for l in self.cat('/build.prop').splitlines() if '=' in l and not l.startswith('#'))
        self.version = self.prop.get('ro.build.product2', '?')
        m = re.search(r'\.V(\d+)\.', self.version)
        need(m, f'{label}: no version number in ro.build.product2 ({self.version})')
        self.number = int(m[1])
        self.boot = BootImage(work / 'boot.img')

    def check_manifest(self, files):
        vers = sorted(self.root.glob('*.ver'))
        need(len(vers) == 1, f'{self.label}: expected one .ver manifest in {self.root}, found {len(vers)}')
        base, listed = vers[0].stem, {}
        for d, n, crc, size in re.findall(r'(' + re.escape(base) + r'[^|\r\n]*)\|([^|\r\n]+)\|\d+\|(-?\d+)\|(\d+)\|', vers[0].read_bytes().decode('utf-8-sig', 'replace')):
            listed['/'.join(d.split('\\')[1:] + [n])] = (int(crc) & 0xffffffff, int(size))
        for f in files:
            rel = f.relative_to(self.root).as_posix()
            need(f.is_file() and rel in listed, f'{self.label}: {rel} is missing from the folder or its manifest')
            crc = 0
            for b in chunks(f):
                crc = zlib.crc32(b, crc)
            need((crc, f.stat().st_size) == listed[rel], f'{self.label}: {rel} is damaged (does not match the manifest)')

    def cat(self, path, image='system.ext4'):
        return run('debugfs', '-R', f'cat {path}', self.dir / image)

    def has(self, path):
        return 'Inode:' in run('debugfs', '-R', f'stat {path}', self.dir / 'system.ext4')


class BootImage:
    def __init__(self, path):
        d = Path(path).read_bytes()
        need(d[:8] == b'ANDROID!', f'{path.name} is not an Android boot image')
        ks, ka, rs, ra, _, _, tags, page = struct.unpack('<8I', d[8:40])
        up = lambda n: (n + page - 1) // page * page
        self.layout = (ka, ra, tags, page, d[64:576].rstrip(b'\0'))
        kernel, rd = d[page:page + ks], d[page + up(ks):page + up(ks) + rs]
        self.files = dict(self.cpio(zlib.decompressobj(31).decompress(rd)))
        self.config = None
        i = kernel.find(b'IKCFG_ST')
        if i >= 0:
            self.config = zlib.decompressobj(31).decompress(kernel[i + 8:])

    @staticmethod
    def cpio(d):
        p = 0
        while d[p:p + 6] == b'070701':
            f = [int(d[p + 6 + 8 * i:p + 14 + 8 * i], 16) for i in range(13)]
            size, nlen = f[6], f[11]
            name = d[p + 110:p + 110 + nlen - 1].decode()
            if name == 'TRAILER!!!':
                return
            s = (p + 110 + nlen + 3) & ~3
            yield name, d[s:s + size]
            p = (s + size + 3) & ~3


# ---------------------------------------------------------------- checks before building

def check_pair(old, new):
    sha = digest(old.dir / 'lk.rom')
    if sha not in UNLOCKED:
        locked = b'mobis_verify_image' in (old.dir / 'lk.rom').read_bytes()
        raise Refuse(f'the OLD firmware ({old.version}) has a bootloader ' +
                     ('that only accepts signed USB updates; are the two folders swapped?' if locked else 'this tool has not been checked with') +
                     f'\n  supported: {", ".join(n for n, _ in UNLOCKED.values())}')
    need(new.number > old.number, f'the NEW firmware ({new.version}) is not newer than the OLD one ({old.version})')
    for fw in (old, new):
        for k, v in PRODUCT:
            need(fw.prop.get('ro.product.' + k) == v, f'{fw.label}: ro.product.{k} is {fw.prop.get("ro.product." + k)}, expected {v}; this is for another car')
        need((fw.dir / 'system.ext4').stat().st_size == P2_LEN * SECTOR, f'{fw.label}: the system image does not fill its partition exactly')
        for n, m in MAX_SIZE.items():
            need((fw.dir / n).stat().st_size <= m, f'{fw.label}: {n} is too big for its partition')
        need(fw.vr.stat().st_size <= P14_LEN * SECTOR and fw.vr.stat().st_size % BLOCK == 0, f'{fw.label}: vr.img does not fit its partition')
    need(old.boot.layout == new.boot.layout, 'the two kernels expect different load addresses or arguments from the bootloader')
    need(digest(old.dir / 'dram.rom') == digest(new.dir / 'dram.rom'), 'the memory setup differs between the versions')
    need(old.boot.files['fstab.tcc893x'] == new.boot.files['fstab.tcc893x'], 'the partition layout differs between the versions')
    rc = new.boot.files['init.rc'].decode(errors='replace')
    for svc in ('service flash_recovery /system/etc/install-recovery.sh', 'service sshd /system/bin/start-ssh'):
        need(svc in rc, f'the new firmware has no "{svc}", which is what starts SSH')
    for p in ('/etc/install-recovery.sh', '/bin/start-ssh', '/xbin/sshd', '/etc/ssh'):
        need(not new.has(p), f'the new firmware already contains {p}; use an unmodified one')
    if old.boot.config != new.boot.config:
        say('  WARNING: the kernels were built with different settings; this mix is less certain to start')


def read_public_key(path):
    text = Path(path).read_text()
    need('PRIVATE KEY' not in text, f'{path} is a PRIVATE key; pass the matching .pub file')
    fingerprint = ' '.join(run('ssh-keygen', '-l', '-f', path).split()[:2])
    # drop the comment, usually user@computer, so that it does not end up in the package
    lines = [l.split() for l in text.splitlines() if l.strip() and not l.startswith('#')]
    need(len(lines) == 1 and lines[0][0].startswith(('ssh-', 'ecdsa-')), f'{path} should hold exactly one plain public key')
    return ' '.join(lines[0][:2]) + ' headunit\n', fingerprint


# ---------------------------------------------------------------- modifying the system image

def modify_system(new, pubkey, host_key):
    """Edit new/system.ext4 in place, then prove that only the intended files changed."""
    src = new.dir / 'files'
    src.mkdir()
    img = new.dir / 'system.ext4'
    stock, after = new.dir / 'tree_stock', new.dir / 'tree_new'
    stock.mkdir(), after.mkdir()
    run('debugfs', '-R', f'rdump / {stock.name}', img, cwd=new.dir)

    put = {}   # path in the image -> (content, mode, gid)
    put['/build.prop'] = ((stock / 'build.prop').read_bytes() + b'\n# local additions\npersist.service.adb.tcp.enable=1\nservice.adb.tcp.port=5555\n', 0o644, 0)
    put['/etc/install-recovery.sh'] = ((ASSETS / 'install-recovery.sh').read_bytes(), 0o755, 0)
    put['/bin/start-ssh'] = ((ASSETS / 'start-ssh').read_bytes(), 0o755, 2000)
    put['/xbin/sshd'] = ((ASSETS / 'sshd').read_bytes(), 0o755, 2000)
    put['/etc/ssh/ssh_host_ed25519_key'] = (host_key.read_bytes(), 0o600, 0)
    put['/etc/ssh/authorized_keys'] = (pubkey.encode(), 0o600, 0)
    if (stock / HIDE[1:]).exists():
        put[HIDE] = (b'<permissions>\n</permissions>\n', 0o644, 0)
        say('  ADB menu: unhidden')
    if (stock / RULES[1:]).exists():
        t = (stock / RULES[1:]).read_bytes().decode()
        need(t.count(RULES_ANCHOR) == 1, 'the firewall rules look different from the known ones; SSH and ADB would be blocked')
        extra = ''.join(f'-A DEBUG_IN -i {i} -p tcp -m tcp --dport {p} -j ACCEPT\n' for i in ('wlan0', 'eth0') for p in (22, 5555))
        put[RULES] = (t.replace(RULES_ANCHOR, RULES_ANCHOR + extra).encode(), 0o755, 2000)
        say('  firewall: ports 22 and 5555 opened on wlan0 and eth0')
    else:
        need(not (stock / RULES_LOADER[1:]).exists(), 'the new firmware loads a firewall from an unknown place; SSH and ADB might be blocked')
        say('  firewall: none in this version')

    cmd = ['mkdir /etc/ssh', 'sif /etc/ssh mode 040700', 'sif /etc/ssh uid 0', 'sif /etc/ssh gid 0']
    for i, (path, (data, mode, gid)) in enumerate(put.items()):
        (src / str(i)).write_bytes(data)
        if (stock / path[1:]).exists():
            cmd.append(f'rm {path}')
        cmd += [f'write files/{i} {path}', f'sif {path} mode 0100{mode:o}', f'sif {path} uid 0', f'sif {path} gid {gid}']
    (new.dir / 'edit.txt').write_text('\n'.join(cmd) + '\n')
    run('debugfs', '-w', '-f', 'edit.txt', 'system.ext4', cwd=new.dir)   # reports errors only as text, hence the checks below

    run('e2fsck', '-fn', img)
    run('debugfs', '-R', f'rdump / {after.name}', img, cwd=new.dir)
    a, b = tree(stock), tree(after)
    changed = {p for p in a.keys() | b.keys() if a.get(p) != b.get(p)}
    need(changed == set(put) | {'/etc/ssh'}, f'unexpected difference in the system image: {sorted(changed ^ (set(put) | {"/etc/ssh"}))[:8]}')
    for path, (data, mode, gid) in put.items():
        need((after / path[1:]).read_bytes() == data, f'{path} was not written correctly')
        st = run('debugfs', '-R', f'stat {path}', img)
        need(re.search(rf'Mode:\s+0?{mode:o}\b', st) and re.search(rf'User:\s+0\s+Group:\s+{gid}\b', st), f'{path} has wrong permissions')
    if '/bin/amossu' not in b:
        say('  WARNING: no /system/bin/amossu in this version, so ADB gives a normal shell, not root (SSH is still root)')
    shutil.rmtree(stock), shutil.rmtree(after)
    say(f'  system image: {len(put)} files added or changed, everything else untouched')


def tree(root):
    out = {}
    for d, dirs, files in os.walk(root):
        for n in dirs + files:
            p = os.path.join(d, n)
            out['/' + os.path.relpath(p, root)] = ('link', os.readlink(p)) if os.path.islink(p) else ('dir',) if os.path.isdir(p) else ('file', digest(p))
    return out


# ---------------------------------------------------------------- package format

def sparse(system, vr):
    """Android sparse image: /system, a gap, then the voice data on partition 14.
    RAW chunks only: this updater skips FILL chunks without writing them. The voice data travels here because the updater's
    own vr.img writer reads from an uninitialised offset, and a blank partition 14 stops Android's late services."""
    s, v = os.path.getsize(system) // BLOCK, os.path.getsize(vr) // BLOCK
    parts = [(0xCAC1, s, system), (0xCAC3, (P14 - P2) * SECTOR // BLOCK - s, None), (0xCAC1, v, vr)]
    yield struct.pack('<IHHHHIIII', 0xED26FF3A, 1, 0, 28, 12, BLOCK, sum(p[1] for p in parts), len(parts), 0)
    for kind, count, src in parts:
        yield struct.pack('<HHII', kind, 0, count, 12 + (count * BLOCK if src else 0))
        if src:
            yield from chunks(src)


def encrypt(data, size, offset, dst):
    """Size and offset, then AES-128-CBC in 4 KiB pieces that each restart from the same IV."""
    head = struct.pack('<IQ', size, offset)
    crc, done, buf = zlib.crc32(head), 0, b''
    with open(dst, 'wb') as o:
        o.write(head)

        def put(b):
            nonlocal crc, done
            e = AES.new(KEY, AES.MODE_CBC, IV).encrypt(b + bytes(-len(b) % 16))
            o.write(e)
            crc, done = zlib.crc32(e, crc), done + len(e)
        for c in data:
            buf += c
            whole = len(buf) // BLOCK * BLOCK
            for i in range(0, whole, BLOCK):
                put(buf[i:i + BLOCK])
            buf = buf[whole:]
        if buf:
            put(buf)
    need(done == size + -size % 16, f'{dst}: wrong length')
    return struct.pack('<II', os.path.getsize(dst), crc)


def write_package(img, out):
    """img: name -> path for the five images and vr.img."""
    out.mkdir(parents=True)
    size = os.path.getsize
    jobs = [('lk.rom', chunks(img['lk.rom']), size(img['lk.rom']), 0),
            ('boot.img', chunks(img['boot.img']), size(img['boot.img']), WRITE_AT['boot.img']),
            ('system.img', sparse(img['system.ext4'], img['vr.img']), size(img['system.ext4']) + size(img['vr.img']) + 28 + 3 * 12, WRITE_AT['system.ext4']),
            ('recovery.img', chunks(img['recovery.img']), size(img['recovery.img']), WRITE_AT['recovery.img']),
            ('splash.img', chunks(img['splash.img']), size(img['splash.img']), WRITE_AT['splash.img']),
            ('partition.dat', chunks(ASSETS / 'partition.dat'), size(ASSETS / 'partition.dat'), 0)]
    info = b''
    for name, data, n, off in jobs:
        name = 'encrypt_' + name
        info += name.encode().ljust(32, b'\0') + encrypt(data, n, off, out / name)
    (out / 'file_info').write_bytes(info)


# ---------------------------------------------------------------- simulated flash

def simulate(usb, lk_path, emmc_path):
    """Run the bootloader's updater routine on an ARM CPU emulator, with USB reads and eMMC writes simulated."""
    from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
    from unicorn import arm_const as A
    offset = UNLOCKED[digest(lk_path)][1]
    base, heap, stack, end = 0x80000000, 0x90000000, 0xE0000000, 0xF0000000
    u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    u.mem_map(base, 64 << 20), u.mem_write(base, Path(lk_path).read_bytes()[offset:])
    u.mem_map(heap, 128 << 20), u.mem_map(stack - (4 << 20), 8 << 20), u.mem_map(end, 4096)
    # junk in memory and registers exposes any use of uninitialised values
    u.mem_write(stack - (4 << 20), b'\xa5' * (4 << 20)), u.mem_write(heap, b'\xa5' * (128 << 20))
    for i in range(13):
        u.reg_write(getattr(A, f'UC_ARM_REG_R{i}'), 0x1234567 + 0x11110 * i)
    u.reg_write(A.UC_ARM_REG_SP, stack), u.reg_write(A.UC_ARM_REG_LR, end)

    st = dict(erased=0, bad=0, key=None, iv=None, lk=None, log=[], error=None)
    written, open_files = bytearray(EMMC // SECTOR), {}
    regs = [getattr(A, f'UC_ARM_REG_R{i}') for i in range(4)]
    emmc = open(emmc_path, 'wb+')
    emmc.truncate(EMMC)

    def arg(i):
        return u.reg_read(regs[i]) if i < 4 else struct.unpack('<I', u.mem_read(u.reg_read(A.UC_ARM_REG_SP) + 4 * (i - 4), 4))[0]

    def text(p):
        b = b''
        while not b.endswith(b'\0'):
            b += bytes(u.mem_read(p, 1))
            p += 1
        return b[:-1].decode('latin1')

    def ref(p):
        q, n = struct.unpack('<II', u.mem_read(p, 8))
        return bytes(u.mem_read(q, n))

    def log():
        n = [0]

        def one(m):
            n[0] += 1
            v = arg(n[0])
            return text(v) if m[0][-1] == 's' else '%x' % v if m[0][-1] in 'xX' else str(v)
        try:
            st['log'].append(re.sub(r'%[-0-9l]*[sdxXu]', one, text(arg(0))).strip())
        except UcError:
            pass

    def usb_file(name):
        p = Path(usb) / name
        return p if p.is_file() else None

    def read():
        p, buf, n, off = usb_file(text(arg(0))), arg(1), arg(2), arg(3)
        if not p:
            return -1
        f = open_files.get(p) or open_files.setdefault(p, open(p, 'rb'))
        f.seek(off)
        d = f.read(n) if n else f.read()
        if d:
            u.mem_write(buf, d)
        return len(d) or -1

    def write():
        lba, count, buf = arg(2), arg(3), arg(4)
        if not st['erased'] or (lba + count) * SECTOR > EMMC:
            st['bad'] += 1
        else:
            emmc.seek(lba * SECTOR)
            emmc.write(u.mem_read(buf, count * SECTOR))
            written[lba:lba + count] = b'\1' * count
        return count

    def aes():
        s, d, n = struct.unpack('<III', u.mem_read(arg(0), 12))
        u.mem_write(d, AES.new(st['key'], AES.MODE_CBC, st['iv']).decrypt(bytes(u.mem_read(s, n))))

    def memset():
        d, c, n = arg(0), arg(1), arg(2)
        if n:
            u.mem_write(d, bytes([c & 255]) * n)
        return d

    def memcpy():
        d, s, n = arg(0), arg(1), arg(2)
        if n:
            u.mem_write(d, bytes(u.mem_read(s, n)))
        return d

    hooks = {0x80006a38: log, 0x80006a84: lambda: 0, 0x80006a10: log, 0x8000385c: read,
             0x80003820: lambda: (lambda p: p.stat().st_size if p else 0)(usb_file(text(arg(0)))),
             0x8001b734: lambda: heap, 0x8000057c: write, 0x80011050: lambda: st.update(erased=st['erased'] + 1),
             0x8000ed8c: lambda: 0, 0x8000ed28: lambda: 0, 0x8000ed50: lambda: st.update(key=ref(arg(0))),
             0x8000ed64: lambda: st.update(iv=ref(arg(0))), 0x8000ed78: aes,
             0x800006d4: lambda: st.update(lk=(text(arg(0)), bytes(u.mem_read(arg(5), arg(4))))),
             0x8001ab18: memset, 0x8001ab88: memcpy, 0x80001868: lambda: 0,
             0x80018a08: lambda: zlib.crc32(u.mem_read(arg(1), arg(2)), arg(0))}

    calls = [0]

    def hook(uc, address, size, fn):
        calls[0] += 1
        try:
            r = fn()
        except Exception as e:           # would otherwise be lost inside the emulator
            st['error'] = st['error'] or f'{type(e).__name__}: {e}'
            return uc.emu_stop()
        u.reg_write(A.UC_ARM_REG_R0, (r or 0) & 0xffffffff)
        u.reg_write(A.UC_ARM_REG_PC, u.reg_read(A.UC_ARM_REG_LR))
    for a, fn in hooks.items():
        u.hook_add(UC_HOOK_CODE, hook, fn, a, a)

    done = threading.Event()

    def watchdog():                      # on some errors the updater waits forever for a restart
        seen = -1
        while not done.wait(10):
            if calls[0] == seen:
                st['error'] = st['error'] or 'the updater stopped responding'
                return u.emu_stop()
            seen = calls[0]
    threading.Thread(target=watchdog, daemon=True).start()
    try:
        u.emu_start(0x80005fe8, end)
    except UcError as e:
        st['error'] = st['error'] or str(e)
    finally:
        done.set()
    st['returned'], st['finished'] = u.reg_read(A.UC_ARM_REG_R0), u.reg_read(A.UC_ARM_REG_PC) == end
    emmc.close()
    for f in open_files.values():
        f.close()
    return st, written


def partition_table(f):
    """Follow the MBR and its chain of extended records -> (record sectors, [(start, length)])."""
    def record(lba):
        f.seek(lba * SECTOR)
        m = f.read(SECTOR)
        need(m[510:] == b'\x55\xaa', f'no partition record at sector {lba}')
        return [(m[446 + 16 * i + 4],) + struct.unpack('<II', m[454 + 16 * i:462 + 16 * i]) for i in range(4)]
    parts, ext = [], None
    for kind, start, n in record(0):
        if kind in (5, 15):
            ext = start
        elif n:
            parts.append((start, n))
    need(ext, 'no extended partition')
    recs, cur = [0], ext
    while True:
        recs.append(cur)
        r = record(cur)
        parts.append((cur + r[0][1], r[0][2]))
        if not r[1][1]:
            return recs, parts
        cur = ext + r[1][1]
        need(len(recs) < 32, 'partition table loops')


def verify_flash(usb, img, scratch):
    """Flash the package in the simulator and compare every sector of the result."""
    st, written = simulate(usb, img['lk.rom'], scratch)
    tail = '\n    '.join(st['log'][-6:])
    need(not st['error'] and st['finished'] and st['returned'] == 0 and st['erased'] == 1 and not st['bad'],
         f'simulated flash failed: {st["error"] or "the updater reported an error"}\n    {tail}')
    need((st['key'], st['iv']) == (KEY, IV), 'the updater used another key')
    lk = Path(img['lk.rom']).read_bytes()
    need(st['lk'] and st['lk'][0] == 'bootloader' and st['lk'][1][:len(lk)] == lk and not any(st['lk'][1][len(lk):]), 'the bootloader would be written wrongly')
    allowed = bytearray(len(written))
    with open(scratch, 'rb') as f:
        for name, at in {**WRITE_AT, 'vr.img': P14 * SECTOR}.items():
            f.seek(at)
            sectors = 0
            for b in chunks(img[name]):
                need(f.read(len(b)) == b, f'{name} would be written wrongly')
                sectors += (len(b) + SECTOR - 1) // SECTOR
            s = at // SECTOR
            need(written.count(1, s, s + sectors) == sectors, f'parts of {name} would not be written')
            room = -(-sectors // 8) * 8
            allowed[s:s + room] = b'\1' * room
        recs, parts = partition_table(f)
    order = sorted(parts)
    need(all(a + n <= b for (a, n), (b, _) in zip(order, order[1:])) and sum(order[-1]) * SECTOR <= EMMC, 'the partition table is inconsistent')
    need((P2, P2_LEN) in parts and (P14, P14_LEN) in parts, 'the partition table does not match the image positions')
    for r in recs:
        allowed[r] = 1
    stray = int.from_bytes(written, 'little') & ~int.from_bytes(allowed, 'little')
    need(not stray, 'the updater would write outside the expected areas')
    os.unlink(scratch)


def make(img, out, scratch):
    write_package(img, out / 'security_force')
    verify_flash(out, img, scratch)


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description='Build a USB recovery package: new firmware, old unlocked bootloader, SSH and ADB always on.')
    ap.add_argument('old', help='folder with the OLD firmware (V126), as downloaded')
    ap.add_argument('new', help='folder with the NEW firmware, as downloaded')
    ap.add_argument('--ssh-key', required=True, metavar='FILE.pub', help='public key that may log in over SSH')
    ap.add_argument('--host-key', metavar='FILE', help="reuse this ed25519 key as the unit's SSH identity (default: make a new one)")
    ap.add_argument('--out', default='recovery_out', help='folder to create (default: %(default)s)')
    ap.add_argument('--no-rescue', action='store_true', help='skip the extra package with the unmodified old firmware')
    ap.add_argument('--zip-password', default=zip_password(), help=argparse.SUPPRESS)
    a = ap.parse_args()
    os.environ['PATH'] += ':/usr/sbin:/sbin'
    os.environ['LC_ALL'] = 'C'
    missing = [t for t in ('debugfs', 'e2fsck', 'unzip', 'ssh-keygen') if not shutil.which(t)]
    need(not missing, f'please install: {", ".join(missing)} (packages e2fsprogs, unzip, openssh)')
    for n, h in ASSET_SHA.items():
        need(digest(ASSETS / n) == h, f'assets/{n} is damaged')
    pubkey, fingerprint = read_public_key(a.ssh_key)
    out = Path(a.out).resolve()
    need(not out.exists(), f'{out} already exists; choose another --out')
    for src in (a.old, a.new):
        need(not out.is_relative_to(Path(src).resolve()), '--out must not be inside a firmware folder')
    out.parent.mkdir(parents=True, exist_ok=True)
    need(shutil.disk_usage(out.parent).free > 6 << 30, f'needs 6 GB free in {out.parent}')
    work = out / 'work'
    work.mkdir(parents=True)
    try:
        say('[1/5] Checking and unpacking both firmware folders')
        with ProcessPoolExecutor(2) as ex:
            old, new = [j.result() for j in [ex.submit(Firmware, 'OLD', a.old, work / 'old', a.zip_password), ex.submit(Firmware, 'NEW', a.new, work / 'new', a.zip_password)]]
        say(f'  old: {old.version}\n  new: {new.version}')
        say('[2/5] Checking that they can be combined')
        check_pair(old, new)
        say('[3/5] Adding SSH and ADB')
        keys = out / 'private'
        keys.mkdir(mode=0o700)
        host = keys / 'ssh_host_ed25519_key'
        if a.host_key:
            shutil.copyfile(a.host_key, host)
            host.chmod(0o600)
        else:
            run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'headunit', '-f', host)
        pub = run('ssh-keygen', '-y', '-P', '', '-f', host)
        need(pub.startswith('ssh-ed25519 '), '--host-key must be an ed25519 private key without a passphrase')
        host.with_name(host.name + '.pub').write_text(pub)
        host_print = run('ssh-keygen', '-l', '-f', str(host) + '.pub').split()[1]
        modify_system(new, pubkey, host)
        say('[4/5] Building the packages and test-flashing them in the simulator')
        files = lambda fw: {n: fw.dir / n for n in IMAGES + ['vr.img']}
        jobs = {f'modified V{new.number}': ({**files(new), 'lk.rom': old.dir / 'lk.rom'}, out / 'usb', work / 'emmc1')}
        if not a.no_rescue:
            jobs[f'stock V{old.number} (rescue)'] = (files(old), out / 'usb' / f'RESCUE_stock_V{old.number}', work / 'emmc2')
        with ProcessPoolExecutor(2) as ex:
            running = {n: ex.submit(make, *j) for n, j in jobs.items()}
            for n, j in running.items():
                j.result()
                say(f'  {n}: PASS, every image lands correctly')
        say('[5/5] Cleaning up')
        shutil.rmtree(work)
    except BaseException:
        shutil.rmtree(out, ignore_errors=True)
        raise
    say(f'''
Done: {out / 'usb'}
  Copy everything in that folder to the top level of an empty FAT32 USB drive, then eject it properly.
  Read README.md before flashing: the order matters, and flashing erases the whole unit without asking.

  SSH login key:      {fingerprint}
  SSH host key:       {host_print}
  Keep to yourself:   {keys} (the USB package contains the same host key)''')


if __name__ == '__main__':
    try:
        main()
    except Refuse as e:
        sys.exit(f'\nSTOPPED, nothing was built: {e}')
    except KeyboardInterrupt:
        sys.exit('\nCancelled, nothing was built')
