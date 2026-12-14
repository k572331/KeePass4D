"""Generates KDBX 3.1 / 4.x test databases plus independent '.expected' dumps.

Requires: pip install pykeepass pycryptodomex
Usage:    python gen_kdbx.py <output dir>
          python gen_kdbx.py --verify <dir>  (pykeepass check of <dir>\written\*.kdbx saved by KdbxTest)
"""
import base64, gzip, hashlib, os, struct, sys, uuid
from xml.sax.saxutils import escape
from Cryptodome.Cipher import AES, Salsa20
from pykeepass import create_database

PW = 'p\u00e4ssw\u00f6rd\u20ac'
BIN1 = b'hello binary\x00\x01\x02' * 200
BIN2 = os.urandom(1500)

# (group path, title, user, password, url, notes, custom fields, [(binary name, data)], history passwords)
ENTRIES = [
    ('Internet', 'Title1', 'user1', 'pw-\u00e4\u00f6\u00fc', 'http://a.b', 'line1\nline2',
     {'Custom': 'Value1', 'Secret': 'S3cr3t'}, [('a.bin', BIN1)], ['old1', 'old2']),
    ('Internet/Sub', 'Nested', 'u2', 'pw2', '', '', {}, [('b.bin', BIN2), ('a.bin', BIN1)], []),
    ('', 'Root entry', 'root', 'r00t', 'https://x', 'n', {'k': 'v'}, [], ['h1']),
]
GROUPS = ['Internet', 'Internet/Sub']


def sha8(b):
    return hashlib.sha256(b).hexdigest()[:8]


def expected(path):
    lines = ['G|' + g for g in GROUPS]
    for g, t, u, p, url, notes, cf, bins, hist in ENTRIES:
        fields = ';'.join('%s=%s' % kv for kv in sorted(cf.items()))
        bs = ';'.join('%s:%d:%s' % (n, len(d), sha8(d)) for n, d in sorted(bins))
        lines.append('E|%s|%s|%s|%s|%s|%s|%d|%s|%s' % (
            g, t, u, p, url, notes.replace('\n', '\\n'), len(hist), fields, bs))
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(sorted(lines)) + '\n')


PPG = bytes(range(16))


def add_extras_v4(kp):
    """Elements KeePass4D does not model: they must survive a load/save round trip."""
    from lxml import etree
    top = kp.tree.getroot() if hasattr(kp.tree, 'getroot') else kp.tree
    meta = top.find('Meta')
    x = etree.SubElement(meta, 'X-MetaExtra', Attr='1')
    etree.SubElement(x, 'Sub').text = 'val'
    color = meta.find('Color')
    if color is None:
        color = etree.SubElement(meta, 'Color')
    color.text = '#000000'
    etree.SubElement(top.find('Root'), 'X-RootExtra').text = 'r'
    etree.SubElement(top, 'X-FileExtra').text = 'f'
    g = kp.find_groups(name='Internet', first=True)._element
    etree.SubElement(g, 'Tags').text = 'gt1;gt2'
    etree.SubElement(g, 'PreviousParentGroup').text = base64.b64encode(PPG).decode()
    etree.SubElement(g, 'X-GroupExtra').text = 'g'
    e = kp.find_entries(title='Title1', first=True)._element
    etree.SubElement(e, 'QualityCheck').text = 'False'
    etree.SubElement(e, 'PreviousParentGroup').text = base64.b64encode(PPG).decode()
    etree.SubElement(e, 'X-EntryExtra', A='b').text = 'e'


def make_v4(path, kdf, cipher, keyfile=None, password=PW, extras=False):
    kp = create_database(path, password=password or None, keyfile=keyfile)
    kdb = kp.kdbx.header.value.dynamic_header
    d = kdb.kdf_parameters.data.dict
    if kdf == 'argon2id':
        d['$UUID'].value = bytes.fromhex('9E298B1956DB4773B23DFC3EC6F0A1E6')
    d['M'].value = 2 * 1024 * 1024
    d['I'].value = 3
    d['P'].value = 2
    if cipher == 'chacha20':
        kdb.cipher_id.data = 'chacha20'
        kdb.encryption_iv.data = os.urandom(12)
    groups = {'': kp.root_group}
    for g in GROUPS:
        parent, _, name = g.rpartition('/')
        groups[g] = kp.add_group(groups[parent], name)
    for g, t, u, p, url, notes, cf, bins, hist in ENTRIES:
        e = kp.add_entry(groups[g], t, u, hist[0] if hist else p, url, notes=notes)
        for h in hist[1:] + ([p] if hist else []):
            e.save_history()
            e.password = h
        for k, v in cf.items():
            e.set_custom_property(k, v, protect=(k == 'Secret'))
        for n, data in bins:
            bid = kp.add_binary(data, compressed=False, protected=(n == 'a.bin'))
            e.add_attachment(bid, n)
    if extras:
        add_extras_v4(kp)
    kp.save()
    expected(path + '.expected')


def hashed_blocks(data):
    out = b''
    idx = 0
    for i in range(0, len(data), 1024 * 1000):
        blk = data[i:i + 1024 * 1000]
        out += struct.pack('<I', idx) + hashlib.sha256(blk).digest() + struct.pack('<i', len(blk)) + blk
        idx += 1
    return out + struct.pack('<I', idx) + b'\0' * 32 + struct.pack('<i', 0)


def make_v3(path, keydata=None, password=PW, extras=False):
    rounds = 2000
    master_seed, tseed, iv = os.urandom(32), os.urandom(32), os.urandom(16)
    psk, start = os.urandom(32), os.urandom(32)
    sal = Salsa20.new(key=hashlib.sha256(psk).digest(), nonce=bytes.fromhex('E830094B97205D2A'))
    b64 = lambda b: base64.b64encode(b).decode()
    prot = lambda s: b64(sal.encrypt(s.encode('utf-8')))
    T = '2024-01-02T03:04:05Z'
    times = ('<Times><CreationTime>%s</CreationTime><LastModificationTime>%s</LastModificationTime>'
             '<LastAccessTime>%s</LastAccessTime><ExpiryTime>%s</ExpiryTime><Expires>False</Expires>'
             '<UsageCount>0</UsageCount><LocationChanged>%s</LocationChanged></Times>' % (T, T, T, T, T))
    pool = []
    for _, _, _, _, _, _, _, bins, _ in ENTRIES:
        for n, d in bins:
            if d not in pool:
                pool.append(d)
    meta = ('<Meta><Generator>gen_kdbx</Generator><DatabaseName>Test v3</DatabaseName>'
            '<DatabaseNameChanged>%s</DatabaseNameChanged><MasterKeyChanged>%s</MasterKeyChanged>'
            '<MasterKeyChangeRec>90</MasterKeyChangeRec><MasterKeyChangeForce>-1</MasterKeyChangeForce>'
            '<MemoryProtection><ProtectTitle>False</ProtectTitle><ProtectUserName>False</ProtectUserName>'
            '<ProtectPassword>True</ProtectPassword><ProtectURL>False</ProtectURL>'
            '<ProtectNotes>False</ProtectNotes></MemoryProtection><HistoryMaxItems>10</HistoryMaxItems>'
            '<HistoryMaxSize>6291456</HistoryMaxSize>%s<Binaries>' % (
                T, T, '<Color>#000000</Color><X-MetaExtra Attr="1"><Sub>val</Sub></X-MetaExtra>' if extras else ''))
    # Meta binaries are protected values too: they come first in document order
    # pykeepass cannot decrypt protected Meta binaries (it only unprotects <Value>), so they are stored unprotected
    for i, d in enumerate(pool):
        meta += '<Binary ID="%d" Compressed="True">%s</Binary>' % (i, b64(gzip.compress(d)))
    meta += '</Binaries></Meta>'

    def entry(t, u, p, url, notes, cf, bins, extra=False):
        x = '<Entry><UUID>%s</UUID><IconID>0</IconID>%s' % (b64(uuid.uuid4().bytes), times)
        for k, v, pr in [('Title', t, 0), ('UserName', u, 0), ('Password', p, 1), ('URL', url, 0), ('Notes', notes, 0)] \
                + [(k, v, int(k == 'Secret')) for k, v in cf.items()]:
            val = ('<Value Protected="True">%s</Value>' % prot(v)) if pr else '<Value>%s</Value>' % escape(v)
            x += '<String><Key>%s</Key>%s</String>' % (k, val)
        for n, d in bins:
            x += '<Binary><Key>%s</Key><Value Ref="%d"/></Binary>' % (n, pool.index(d))
        if extra:
            x += ('<QualityCheck>False</QualityCheck><PreviousParentGroup>%s</PreviousParentGroup>'
                  '<X-EntryExtra A="b">e</X-EntryExtra>' % b64(PPG))
        if extra == 'last':
            # last protected value in document order, so pykeepass (which ignores it) stays in sync
            x += '<X-Prot Protected="True">%s</X-Prot>' % prot('topsecret')
        return x

    groups = {}

    def render(e):
        g, t, u, p, url, notes, cf, bins, hist = e
        x = entry(t, u, p, url, notes, cf, bins, extras and (t == 'Title1' or (t == 'Nested' and 'last')))
        if hist:
            x += '<History>' + ''.join(entry(t, u, h, url, notes, cf, bins) + '</Entry>' for h in hist) + '</History>'
        return x + '</Entry>'

    def group(path):
        name = path.rpartition('/')[2] or 'Root'
        x = '<Group><UUID>%s</UUID><Name>%s</Name><IconID>0</IconID>%s' % (b64(uuid.uuid4().bytes), name, times)
        if extras and path == 'Internet':
            x += ('<Tags>gt1;gt2</Tags><PreviousParentGroup>%s</PreviousParentGroup>'
                  '<X-GroupExtra>g</X-GroupExtra>' % b64(PPG))
        # the Salsa20 stream is order dependent: render entries exactly once, in document order
        for e in ENTRIES:
            if e[0] == path:
                x += render(e)
        for g in GROUPS:
            if g.rpartition('/')[0] == path:
                x += group(g)
        return x + '</Group>'

    xml = ('<?xml version="1.0" encoding="utf-8" standalone="yes"?><KeePassFile>' + meta + '<Root>' + group('')
           + '<DeletedObjects><DeletedObject><UUID>%s</UUID><DeletionTime>%s</DeletionTime></DeletedObject>'
             '</DeletedObjects>%s</Root>%s</KeePassFile>' % (
                 b64(uuid.uuid4().bytes), T, '<X-RootExtra>r</X-RootExtra>' if extras else '',
                 '<X-FileExtra>f</X-FileExtra>' if extras else ''))

    comp = (hashlib.sha256(password.encode('utf-8')).digest() if password else b'') + (keydata or b'')
    ck = hashlib.sha256(comp).digest()
    ecb = AES.new(tseed, AES.MODE_ECB)
    for _ in range(rounds):
        ck = ecb.encrypt(ck)
    tk = hashlib.sha256(ck).digest()
    mk = hashlib.sha256(master_seed + tk).digest()

    def fld(i, d):
        return bytes([i]) + struct.pack('<H', len(d)) + d
    hdr = struct.pack('<IIHH', 0x9AA2D903, 0xB54BFB67, 1, 3)
    hdr += fld(2, bytes.fromhex('31C1F2E6BF714350BE5805216AFC5AFF')) + fld(3, struct.pack('<I', 1))
    hdr += fld(4, master_seed) + fld(5, tseed) + fld(6, struct.pack('<Q', rounds)) + fld(7, iv)
    hdr += fld(8, psk) + fld(9, start) + fld(10, struct.pack('<I', 2)) + fld(0, b'\r\n\r\n')
    payload = start + hashed_blocks(gzip.compress(xml.encode('utf-8')))
    pad = 16 - len(payload) % 16
    payload += bytes([pad]) * pad
    with open(path, 'wb') as f:
        f.write(hdr + AES.new(mk, AES.MODE_CBC, iv).encrypt(payload))
    expected(path + '.expected')


def key_xml_v2(key):
    h = hashlib.sha256(key).hexdigest()[:8].upper()
    hx = key.hex().upper()
    body = ' '.join(hx[i:i + 8] for i in range(0, 64, 8))
    return ('<?xml version="1.0" encoding="utf-8"?>\n<KeyFile><Meta><Version>2.0</Version></Meta>'
            '<Key><Data Hash="%s">\n%s\n</Data></Key></KeyFile>' % (h, body)).encode()


def key_xml_v1(key):
    return ('<?xml version="1.0" encoding="utf-8"?>\n<KeyFile><Meta><Version>1.00</Version></Meta>'
            '<Key><Data>%s</Data></Key></KeyFile>' % base64.b64encode(key).decode()).encode()


def keyfile_cases():
    k = os.urandom(32)
    arbitrary = b'some arbitrary key file content\n' * 10
    # (name, file bytes, key component used in the composite key)
    return [
        ('xml2', key_xml_v2(k), k),
        ('xml1', key_xml_v1(k), k),
        ('raw32', k, k),
        ('hex64', k.hex().encode(), k),
        ('other', arbitrary, hashlib.sha256(arbitrary).digest()),
    ]


def sidecar(path, password, keyfile_path):
    with open(path + '.pw', 'w', encoding='utf-8', newline='') as f:
        f.write(password)
    if keyfile_path:
        with open(path + '.key', 'w', encoding='utf-8', newline='') as f:
            f.write(keyfile_path)


def dump_db(kp):
    lines = []
    for g in kp.groups:
        if g.is_root_group or g.path is None or g.path[0] == 'Recycle Bin':
            continue
        lines.append('G|' + '/'.join(g.path))
    for e in kp.entries:
        gp = '/'.join(e.group.path) if e.group.path else ''
        cf = ';'.join('%s=%s' % (k, v) for k, v in sorted(e.custom_properties.items()))
        bs = ';'.join('%s:%d:%s' % (a.filename, len(a.data), sha8(a.data))
                      for a in sorted(e.attachments, key=lambda a: a.filename))
        lines.append('E|%s|%s|%s|%s|%s|%s|%d|%s|%s' % (
            gp, e.title or '', e.username or '', e.password or '', e.url or '',
            (e.notes or '').replace('\n', '\\n'), len(e.history), cf, bs))
    return '\n'.join(sorted(lines)) + '\n'


def verify_keytest(d):
    """Opens the database written by KeyTest (changed master key, generated key file)."""
    from pykeepass import PyKeePass
    p = os.path.join(d, 'keytest', 'changed.kdbx')
    if not os.path.exists(p):
        print('SKIP keytest (run KeyTest.exe <dir> first)')
        return 0
    pw = open(p + '.pw', encoding='utf-8').read()
    kp = PyKeePass(p, password=pw, keyfile=p + '.keyx')
    ok = any(e.title == 'Rt' for e in kp.entries)
    print('%s keytest/changed.kdbx (generated key file via pykeepass)' % ('OK  ' if ok else 'FAIL'))
    return 0 if ok else 1


def verify_settings(d):
    """Database settings written by KdbxTest.SettingsTests (cipher, KDF, compression, metadata)."""
    from pykeepass import PyKeePass
    sdir = os.path.join(d, 'settings')
    if not os.path.isdir(sdir):
        print('SKIP settings (run KdbxTest.exe <dir> first)')
        return 0
    bad = 0
    # file -> (version major, cipher, kdf, compression)
    want = {'settings_0.kdbx': (4, 'aes256', 'aeskdf', 'gzip'),
            'settings_1.kdbx': (4, 'chacha20', 'argon2', 'none'),
            'settings_2.kdbx': (4, 'chacha20', 'argon2id', 'gzip'),
            'settings_v3.kdbx': (3, 'aes256', 'aeskdf', None)}
    for fn, (major, cipher, kdf, comp) in want.items():
        try:
            kp = PyKeePass(os.path.join(sdir, fn), password='pw')
            hdr = kp.kdbx.header.value.dynamic_header
            comp_got = 'gzip' if hdr.compression_flags.data.compression else 'none'
            if major == 4:
                from pykeepass.kdbx_parsing.kdbx4 import kdf_uuids
                kd = hdr.kdf_parameters.data.dict
                kdf_got = [k for k, v in kdf_uuids.items() if v == kd['$UUID'].value][0]
            else:
                kdf_got = 'aeskdf'
            ok = kp.version[0] == major and kp.encryption_algorithm == cipher and kdf_got == kdf
            if comp is not None:
                ok = ok and comp_got == comp
            if fn != 'settings_v3.kdbx':
                root = kp.tree.getroot().find('Meta')
                ok = ok and root.findtext('DatabaseName') == 'My DB' \
                    and root.findtext('DefaultUserName') == 'alice' \
                    and root.findtext('HistoryMaxItems') == '7' \
                    and root.findtext('RecycleBinEnabled') == 'True'
        except Exception as ex:
            ok = False
            print(repr(ex))
        print('%s settings/%s' % ('OK  ' if ok else 'FAIL', fn))
        bad += 0 if ok else 1
    return bad


def verify(d):
    from pykeepass import PyKeePass
    bad = verify_keytest(d) + verify_settings(d)
    wdir = os.path.join(d, 'written')
    n = 0
    for fn in sorted(os.listdir(wdir)):
        if not fn.endswith('.kdbx'):
            continue
        p = os.path.join(wdir, fn)
        if os.path.exists(p + '.pw'):
            pw = open(p + '.pw', encoding='utf-8').read() or None
        else:
            pw = open(os.path.join(d, 'password.txt'), encoding='utf-8').read()
        kf = None
        if os.path.exists(p + '.key'):
            kf = open(p + '.key', encoding='utf-8').read().strip() or None
        n += 1
        try:
            kpw = PyKeePass(p, password=pw, keyfile=kf)
            got = dump_db(kpw)
            ok = got == open(p + '.expected', encoding='utf-8').read()
            if ok and 'extras' in fn:
                from lxml import etree
                xml = etree.tostring(kpw.tree).decode()
                ok = all(t in xml for t in ('X-MetaExtra', 'X-RootExtra', 'X-FileExtra', 'X-GroupExtra',
                                            'X-EntryExtra', 'gt1;gt2', 'PreviousParentGroup',
                                            '<QualityCheck>False', '#000000'))
                if not ok:
                    got = 'extras missing in XML:\n' + xml
        except Exception as ex:
            got, ok = 'ERR %r' % ex, False
        print('%s %s' % ('OK  ' if ok else 'FAIL', fn))
        if not ok:
            bad += 1
            print(got)
    print('%d files, %d failed' % (n, bad))
    return bad

if __name__ == '__main__':
    if sys.argv[1] == '--verify':
        sys.exit(1 if verify(sys.argv[2]) else 0)
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    make_v4(os.path.join(out, 'v4_argon2d_aes.kdbx'), 'argon2d', 'aes')
    make_v4(os.path.join(out, 'v4_argon2id_chacha.kdbx'), 'argon2id', 'chacha20')
    make_v3(os.path.join(out, 'v3_aeskdf.kdbx'))
    make_v3(os.path.join(out, 'extras_v3.kdbx'), extras=True)
    make_v4(os.path.join(out, 'extras_v4.kdbx'), 'argon2d', 'aes', extras=True)
    with open(os.path.join(out, 'password.txt'), 'w', encoding='utf-8', newline='') as f:
        f.write(PW)
    # key file variants: password+keyfile and keyfile only (KDBX 4 via pykeepass, KDBX 3 via own writer)
    for name, data, comp in keyfile_cases():
        kf = os.path.abspath(os.path.join(out, 'key_%s.key' % name))
        with open(kf, 'wb') as f:
            f.write(data)
        for pw, tag in ((PW, 'pwkey'), ('', 'keyonly')):
            p4 = os.path.join(out, 'v4_%s_%s.kdbx' % (tag, name))
            make_v4(p4, 'argon2d', 'aes', keyfile=kf, password=pw)
            sidecar(p4, pw, kf)
            p3 = os.path.join(out, 'v3_%s_%s.kdbx' % (tag, name))
            make_v3(p3, keydata=comp, password=pw)
            sidecar(p3, pw, kf)
    # corrupted XML key file: hash mismatch must be rejected
    bad = key_xml_v2(os.urandom(32)).replace(b'Hash="', b'Hash="0')[:0] or key_xml_v2(os.urandom(32))
    bad = bad.replace(b'<Data Hash="', b'<Data Hash="FFFFFFFF" X="')
    with open(os.path.join(out, 'key_badhash.key'), 'wb') as f:
        f.write(bad)