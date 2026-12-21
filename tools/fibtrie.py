# Model of Linux's fib_trie (LC-trie) insert and resize, and its
# /proc/net/fib_trie output: the reference for kernel/src/net/fibtrie.rs.
# Check it against a Linux host:
#   ip -4 route show table all > routes.txt
#   python3 tools/fibtrie.py routes.txt | diff - /proc/net/fib_trie
# (tables 52, main and local, as on a host with policy rules).
import ipaddress, sys
KEYLENGTH = 32

class N:
    def __init__(s, key, pos, bits, leaf=False):
        s.pos, s.bits, s.leaf = pos, bits, leaf
        shift = pos + bits
        s.key = (key >> shift) << shift if shift < KEYLENGTH else 0
        if leaf: s.key = key
        s.ch = [None] * (1 << bits) if not leaf else []
        s.empty = (1 << bits) if not leaf else 0
        s.full = 0
        s.parent = None
        s.aliases = []

def full(tn, n):  # tnode_full
    return n is not None and not n.leaf and n.pos + n.bits == tn.pos

def get_index(key, kv):
    if kv.pos >= KEYLENGTH: return 0
    return (key ^ kv.key) >> kv.pos

def put_child(tn, i, n):
    old = tn.ch[i]
    if n is None and old is not None: tn.empty += 1
    elif n is not None and old is None: tn.empty -= 1
    wasfull, isfull = full(tn, old), full(tn, n)
    if wasfull and not isfull: tn.full -= 1
    elif not wasfull and isfull: tn.full += 1
    tn.ch[i] = n
    if n is not None: n.parent = tn

class Trie:
    def __init__(s):
        s.kv = N(0, KEYLENGTH, 0)  # root: pos 32, one child
        s.kv.is_trie = True
    def put_child_root(s, tp, key, n):
        put_child(tp, get_index(key, tp), n)

def is_trie(n): return getattr(n, 'is_trie', False)

def should_inflate(tp, tn):
    used = len(tn.ch)
    threshold = used * (30 if is_trie(tp) else 50)
    used -= tn.empty
    used += tn.full
    return used > 1 and tn.pos and 50 * used >= threshold

def should_halve(tp, tn):
    used = len(tn.ch)
    threshold = used * (15 if is_trie(tp) else 25)
    used -= tn.empty
    return used > 1 and tn.bits > 1 and 100 * used < threshold

def should_collapse(tn):
    used = len(tn.ch) - tn.empty
    if tn.full and used: pass
    return used < 2

def replace(t, old, tn):
    tp = old.parent
    tn.parent = tp
    t.put_child_root(tp, tn.key, tn)
    for c in tn.ch:
        if c is not None: c.parent = tn
    i = len(tn.ch)
    while i:
        i -= 1
        inode = tn.ch[i]
        if full(tn, inode):
            tn = resize(t, inode)
    return tp

def inflate(t, old):
    tn = N(old.key, old.pos - 1, old.bits + 1)
    tn.parent = old.parent
    m = 1 << tn.pos
    i = len(old.ch)
    while i:
        i -= 1
        inode = old.ch[i]
        if inode is None: continue
        if not full(old, inode):
            put_child(tn, get_index(inode.key, tn), inode)
            continue
        if inode.bits == 1:
            put_child(tn, 2 * i + 1, inode.ch[1])
            put_child(tn, 2 * i, inode.ch[0])
            continue
        node1 = N(inode.key | m, inode.pos, inode.bits - 1)
        node0 = N(inode.key, inode.pos, inode.bits - 1)
        k = len(inode.ch); j = k // 2
        while j:
            k -= 1; j -= 1; put_child(node1, j, inode.ch[k]); put_child(node0, j, inode.ch[j])
            k -= 1; j -= 1; put_child(node1, j, inode.ch[k]); put_child(node0, j, inode.ch[j])
        put_child(tn, 2 * i + 1, node1)
        put_child(tn, 2 * i, node0)
    return replace(t, old, tn)

def halve(t, old):
    tn = N(old.key, old.pos + 1, old.bits - 1)
    tn.parent = old.parent
    i = len(old.ch)
    while i:
        i -= 2
        node1, node0 = old.ch[i + 1], old.ch[i]
        if node1 is None or node0 is None:
            put_child(tn, i // 2, node1 or node0)
            continue
        inode = N(node0.key, old.pos, 1)
        put_child(inode, 1, node1)
        put_child(inode, 0, node0)
        put_child(tn, i // 2, inode)
    return replace(t, old, tn)

def collapse(t, old):
    n = None
    for c in old.ch:
        if c is not None: n = c
    tp = old.parent
    t.put_child_root(tp, old.key, n)
    if n is not None: n.parent = tp
    return tp

MAX_WORK = 10
def resize(t, tn):
    tp = tn.parent
    cindex = get_index(tn.key, tp)
    max_work = MAX_WORK
    while should_inflate(tp, tn) and max_work:
        tp = inflate(t, tn)
        max_work -= 1
        tn = tp.ch[cindex]
    tp = tn.parent
    if max_work != MAX_WORK:
        return tp
    while should_halve(tp, tn) and max_work:
        tp = halve(t, tn)
        max_work -= 1
        tn = tp.ch[cindex]
    if should_collapse(tn):
        return collapse(t, tn)
    return tn.parent

def rebalance(t, tn):
    while not is_trie(tn):
        tn = resize(t, tn)

def find(t, key):
    n = t.kv; index = 0
    while True:
        pn = n
        n = n.ch[index] if not n.leaf else None
        if n is None: break
        index = (key ^ n.key) >> n.pos if n.pos < KEYLENGTH else 0
        if index >= (1 << n.bits): n = None; break
        if n.leaf: break
    return pn, n

def insert(t, key, plen, alias):
    tp, l = find(t, key)
    if l is not None:
        # same key: aliases sorted longest prefix first
        l.aliases.append((plen, alias)); l.aliases.sort(key=lambda a: -a[0]); return
    l = N(key, 0, 0, leaf=True); l.aliases = [(plen, alias)]
    n = tp.ch[get_index(key, tp)]
    if n is not None:
        tn = N(key, (key ^ n.key).bit_length() - 1, 1)
        tn.parent = tp
        put_child(tn, get_index(key, tn) ^ 1, n)
        t.put_child_root(tp, key, tn)
        tp = tn
    l.parent = tp
    t.put_child_root(tp, key, l)
    rebalance(t, tp)

def ip(k): return str(ipaddress.IPv4Address(k))

def show(t, name, out):
    out.append(name + ":")
    def walk(n, depth):
        if n.leaf:
            out.append("   " * depth + "  |-- " + ip(n.key))
            for plen, a in n.aliases:
                out.append("   " * (depth + 1) + "  /%d %s" % (plen, a))
        else:
            out.append("   " * (depth - 1) + "  +-- %s/%d %d %d %d" % (ip(n.key), KEYLENGTH - n.pos - n.bits, n.bits, n.full, n.empty))
            for c in n.ch:
                if c is not None: walk(c, depth + (0 if c.leaf else 1))
    root = t.kv.ch[0]
    if root is not None:
        walk(root, 0 if root.leaf else 1)

def stats(t, name, out):
    s = dict(leaves=0, totdepth=0, maxdepth=0, prefixes=0, tnodes=0, sizes={}, null=0)
    def walk(n, depth):
        if n.leaf:
            s['leaves'] += 1; s['totdepth'] += depth; s['maxdepth'] = max(s['maxdepth'], depth); s['prefixes'] += len(n.aliases)
        else:
            s['tnodes'] += 1; s['sizes'][n.bits] = s['sizes'].get(n.bits, 0) + 1; s['null'] += n.empty
            for c in n.ch:
                if c is not None: walk(c, depth + 1)
    root = t.kv.ch[0]
    if root is not None: walk(root, 0)
    out.append(name + ":")
    av = s['totdepth'] * 100 // s['leaves'] if s['leaves'] else 0
    out.append("\tAver depth:     %d.%02d" % (av // 100, av % 100))
    out.append("\tMax depth:      %d" % s['maxdepth'])
    out.append("\tLeaves:         %d" % s['leaves'])
    out.append("\tPrefixes:       %d" % s['prefixes'])
    out.append("\tInternal nodes: %d" % s['tnodes'])
    ptr = 0; line = "\t"
    for b in sorted(s['sizes']):
        line += "  %d: %d" % (b, s['sizes'][b]); ptr += (1 << b) * s['sizes'][b]
    out.append(line)
    out.append("\tPointers: %d" % ptr)
    out.append("Null ptrs: %d" % s['null'])
    return s, ptr

def parse(path):
    tables = {}
    for line in open(path):
        w = line.split()
        if not w: continue
        ty = 'UNICAST'
        if w[0] in ('local', 'broadcast', 'unreachable', 'blackhole', 'prohibit', 'throw', 'multicast', 'anycast'):
            ty = w[0].upper(); w = w[1:]
        dst = w[0]
        if dst == 'default': dst = '0.0.0.0/0'
        net = ipaddress.IPv4Network(dst, strict=False)
        tb = w[w.index('table') + 1] if 'table' in w else 'main'
        scope = w[w.index('scope') + 1] if 'scope' in w else ('host' if ty == 'LOCAL' else 'link' if ty == 'BROADCAST' else 'universe')
        tables.setdefault(tb, []).append((int(net.network_address), net.prefixlen, "%s %s" % (scope, ty)))
    return tables

if __name__ == '__main__':
    tables = parse(sys.argv[1])
    out = []
    names = {'main': 'Main', 'local': 'Local'}
    for tb in ['52', 'main', 'local']:
        t = Trie()
        for k, p, a in tables[tb]:
            insert(t, k, p, a)
        show(t, names.get(tb, 'Id ' + tb), out)
    print("\n".join(out))
