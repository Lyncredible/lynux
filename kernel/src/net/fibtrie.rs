//! A model of Linux's IPv4 FIB trie (net/ipv4/fib_trie.c): the
//! level-compressed trie its insertions and resizes build, for
//! /proc/net/fib_trie and fib_triestat. Only the shape is modeled; lookups
//! use the routing table itself.
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write;

const KEYLENGTH: u32 = 32;
const MAX_WORK: u32 = 10;
/// The trie's root key vector (pos 32, one child).
const ROOT: usize = 0;

struct Node {
    key: u32,
    pos: u32,
    bits: u32,
    leaf: bool,
    parent: usize,
    ch: Vec<Option<usize>>,
    empty: usize,
    full: usize,
    /// A leaf's routes: (prefix length, "scope TYPE"), longest first.
    aliases: Vec<(u8, &'static str)>,
}

pub struct Trie {
    n: Vec<Node>,
}

impl Trie {
    pub fn new() -> Trie {
        let mut t = Trie { n: Vec::new() };
        t.tnode(0, KEYLENGTH, 0);
        t
    }

    fn tnode(&mut self, key: u32, pos: u32, bits: u32) -> usize {
        let shift = pos + bits;
        let key = if shift < KEYLENGTH {
            (key >> shift) << shift
        } else {
            0
        };
        self.n.push(Node {
            key,
            pos,
            bits,
            leaf: false,
            parent: ROOT,
            ch: vec![None; 1 << bits],
            empty: 1 << bits,
            full: 0,
            aliases: Vec::new(),
        });
        self.n.len() - 1
    }

    /// tnode_full: `c` is an internal node right below `tn`'s bits.
    fn full(&self, tn: usize, c: Option<usize>) -> bool {
        c.is_some_and(|c| !self.n[c].leaf && self.n[c].pos + self.n[c].bits == self.n[tn].pos)
    }

    fn index(&self, key: u32, kv: usize) -> usize {
        let k = &self.n[kv];
        if k.pos >= KEYLENGTH {
            0
        } else {
            ((key ^ k.key) >> k.pos) as usize
        }
    }

    fn put(&mut self, tn: usize, i: usize, c: Option<usize>) {
        let old = self.n[tn].ch[i];
        match (old, c) {
            (Some(_), None) => self.n[tn].empty += 1,
            (None, Some(_)) => self.n[tn].empty -= 1,
            _ => {}
        }
        let (was, is) = (self.full(tn, old), self.full(tn, c));
        if was && !is {
            self.n[tn].full -= 1;
        } else if !was && is {
            self.n[tn].full += 1;
        }
        self.n[tn].ch[i] = c;
        if let Some(c) = c {
            self.n[c].parent = tn;
        }
    }

    fn put_root(&mut self, tp: usize, key: u32, c: Option<usize>) {
        let i = self.index(key, tp);
        self.put(tp, i, c);
    }

    fn should_inflate(&self, tp: usize, tn: usize) -> bool {
        let t = &self.n[tn];
        let len = t.ch.len();
        let threshold = len * if tp == ROOT { 30 } else { 50 };
        let used = len - t.empty + t.full;
        used > 1 && t.pos != 0 && 50 * used >= threshold
    }

    fn should_halve(&self, tp: usize, tn: usize) -> bool {
        let t = &self.n[tn];
        let len = t.ch.len();
        let threshold = len * if tp == ROOT { 15 } else { 25 };
        let used = len - t.empty;
        used > 1 && t.bits > 1 && 100 * used < threshold
    }

    fn replace(&mut self, old: usize, tn: usize) -> usize {
        let tp = self.n[old].parent;
        self.n[tn].parent = tp;
        let key = self.n[tn].key;
        self.put_root(tp, key, Some(tn));
        for c in self.n[tn].ch.clone().into_iter().flatten() {
            self.n[c].parent = tn;
        }
        let mut cur = tn;
        for i in (0..self.n[tn].ch.len()).rev() {
            let c = self.n[cur].ch.get(i).copied().flatten();
            if self.full(cur, c) {
                cur = self.resize(c.unwrap());
            }
        }
        tp
    }

    fn inflate(&mut self, old: usize) -> usize {
        let (key, pos, bits) = (self.n[old].key, self.n[old].pos, self.n[old].bits);
        let tn = self.tnode(key, pos - 1, bits + 1);
        self.n[tn].parent = self.n[old].parent;
        let m = 1u32 << (pos - 1);
        for i in (0..self.n[old].ch.len()).rev() {
            let Some(c) = self.n[old].ch[i] else { continue };
            if !self.full(old, Some(c)) {
                let ck = self.n[c].key;
                let j = self.index(ck, tn);
                self.put(tn, j, Some(c));
                continue;
            }
            if self.n[c].bits == 1 {
                let (c1, c0) = (self.n[c].ch[1], self.n[c].ch[0]);
                self.put(tn, 2 * i + 1, c1);
                self.put(tn, 2 * i, c0);
                continue;
            }
            let (ck, cp, cb) = (self.n[c].key, self.n[c].pos, self.n[c].bits);
            let n1 = self.tnode(ck | m, cp, cb - 1);
            let n0 = self.tnode(ck, cp, cb - 1);
            let half = self.n[c].ch.len() / 2;
            for j in 0..half {
                let (a, b) = (self.n[c].ch[j], self.n[c].ch[half + j]);
                self.put(n0, j, a);
                self.put(n1, j, b);
            }
            self.put(tn, 2 * i + 1, Some(n1));
            self.put(tn, 2 * i, Some(n0));
        }
        self.replace(old, tn)
    }

    fn halve(&mut self, old: usize) -> usize {
        let (key, pos, bits) = (self.n[old].key, self.n[old].pos, self.n[old].bits);
        let tn = self.tnode(key, pos + 1, bits - 1);
        self.n[tn].parent = self.n[old].parent;
        for i in (0..self.n[old].ch.len()).step_by(2).rev() {
            let (n0, n1) = (self.n[old].ch[i], self.n[old].ch[i + 1]);
            match (n0, n1) {
                (Some(a), Some(b)) => {
                    let ak = self.n[a].key;
                    let inode = self.tnode(ak, pos, 1);
                    self.put(inode, 1, Some(b));
                    self.put(inode, 0, Some(a));
                    self.put(tn, i / 2, Some(inode));
                }
                (a, b) => self.put(tn, i / 2, a.or(b)),
            }
        }
        self.replace(old, tn)
    }

    fn collapse(&mut self, old: usize) -> usize {
        let c = self.n[old].ch.iter().rev().find_map(|c| *c);
        let tp = self.n[old].parent;
        let key = self.n[old].key;
        self.put_root(tp, key, c);
        tp
    }

    fn resize(&mut self, tn: usize) -> usize {
        let mut tn = tn;
        let mut tp = self.n[tn].parent;
        let cindex = self.index(self.n[tn].key, tp);
        let mut work = MAX_WORK;
        while self.should_inflate(tp, tn) && work > 0 {
            tp = self.inflate(tn);
            work -= 1;
            tn = self.n[tp].ch[cindex].unwrap();
        }
        if work != MAX_WORK {
            return self.n[tn].parent;
        }
        while self.should_halve(tp, tn) && work > 0 {
            tp = self.halve(tn);
            work -= 1;
            tn = self.n[tp].ch[cindex].unwrap();
        }
        if self.n[tn].ch.len() - self.n[tn].empty < 2 {
            return self.collapse(tn);
        }
        self.n[tn].parent
    }

    /// Add route `key`/`plen` ("scope TYPE"), as fib_insert_node.
    pub fn insert(&mut self, key: u32, plen: u8, what: &'static str) {
        // fib_find_node
        let (mut tp, mut n, mut index) = (ROOT, None, 0usize);
        loop {
            let c = self.n[tp].ch.get(index).copied().flatten();
            let Some(c) = c else { break };
            let k = &self.n[c];
            let i = if k.pos >= KEYLENGTH {
                0
            } else {
                ((key ^ k.key) >> k.pos) as usize
            };
            if i >= 1 << k.bits {
                break;
            }
            if k.leaf {
                n = Some(c);
                break;
            }
            tp = c;
            index = i;
        }
        if let Some(l) = n {
            let a = &mut self.n[l].aliases;
            a.push((plen, what));
            a.sort_by_key(|x| core::cmp::Reverse(x.0));
            return;
        }
        self.n.push(Node {
            key,
            pos: 0,
            bits: 0,
            leaf: true,
            parent: tp,
            ch: Vec::new(),
            empty: 0,
            full: 0,
            aliases: vec![(plen, what)],
        });
        let l = self.n.len() - 1;
        let i = self.index(key, tp);
        if let Some(c) = self.n[tp].ch[i] {
            let pos = 31 - (key ^ self.n[c].key).leading_zeros();
            let tn = self.tnode(key, pos, 1);
            self.n[tn].parent = tp;
            let j = self.index(key, tn) ^ 1;
            self.put(tn, j, Some(c));
            self.put_root(tp, key, Some(tn));
            tp = tn;
        }
        self.put_root(tp, key, Some(l));
        let mut cur = tp;
        while cur != ROOT {
            cur = self.resize(cur);
        }
    }

    fn ip(k: u32) -> String {
        let b = k.to_be_bytes();
        format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
    }

    /// fib_trie_seq_show's lines for the whole trie.
    pub fn show(&self, out: &mut String) {
        fn walk(t: &Trie, n: usize, depth: usize, out: &mut String) {
            let x = &t.n[n];
            if x.leaf {
                let _ = writeln!(out, "{}  |-- {}", "   ".repeat(depth), Trie::ip(x.key));
                for (plen, what) in &x.aliases {
                    let _ = writeln!(out, "{}  /{plen} {what}", "   ".repeat(depth + 1));
                }
                return;
            }
            let _ = writeln!(
                out,
                "{}  +-- {}/{} {} {} {}",
                "   ".repeat(depth - 1),
                Trie::ip(x.key),
                KEYLENGTH - x.pos - x.bits,
                x.bits,
                x.full,
                x.empty
            );
            for c in x.ch.iter().flatten() {
                walk(t, *c, depth + 1 - usize::from(t.n[*c].leaf), out);
            }
        }
        if let Some(r) = self.n[ROOT].ch[0] {
            walk(self, r, usize::from(!self.n[r].leaf), out);
        }
    }

    /// trie_show_stats' lines.
    pub fn stats(&self, out: &mut String) {
        let (mut leaves, mut tot, mut max, mut prefixes, mut tnodes, mut null) = (0, 0, 0, 0, 0, 0);
        let mut sizes = [0u32; 32];
        let mut stack: Vec<(usize, usize)> =
            self.n[ROOT].ch[0].map(|r| (r, 0)).into_iter().collect();
        while let Some((n, d)) = stack.pop() {
            let x = &self.n[n];
            if x.leaf {
                leaves += 1;
                tot += d;
                max = max.max(d);
                prefixes += x.aliases.len();
            } else {
                tnodes += 1;
                sizes[x.bits as usize] += 1;
                null += x.empty;
                stack.extend(x.ch.iter().flatten().map(|c| (*c, d + 1)));
            }
        }
        let av = (tot * 100).checked_div(leaves).unwrap_or(0);
        let _ = write!(
            out,
            "\tAver depth:     {}.{:02}\n\tMax depth:      {max}\n\tLeaves:         {leaves}\n\
             \tPrefixes:       {prefixes}\n\tInternal nodes: {tnodes}\n\t",
            av / 100,
            av % 100
        );
        let mut pointers = 0;
        for (b, n) in sizes.iter().enumerate().skip(1).filter(|(_, n)| **n != 0) {
            let _ = write!(out, "  {b}: {n}");
            pointers += (1usize << b) * *n as usize;
        }
        // Linux's struct sizes: leaf 48, fib_alias 56, tnode 40, pointer 8.
        let bytes = 48 * leaves + 56 * prefixes + 40 * tnodes + 8 * pointers;
        let _ = write!(
            out,
            "\n\tPointers: {pointers}\nNull ptrs: {null}\nTotal size: {}  kB\n",
            bytes.div_ceil(1024)
        );
    }
}
