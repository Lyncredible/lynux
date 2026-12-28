//! Random numbers: ChaCha20 keyed from the CPU's generator, erasing its key
//! after every use, as Linux's crng.
use crate::arch::msr::rdtsc;
use crate::sync::SpinLock;
use core::sync::atomic::{AtomicU8, Ordering};

struct Rng {
    key: [u32; 8],
    /// The TSC when fresh entropy was last mixed in; 0: never.
    seeded: u64,
}

static RNG: SpinLock<Rng> = SpinLock::new(Rng {
    key: [0; 8],
    seeded: 0,
});

/// Mix in fresh entropy after this many TSC cycles (about a second).
const RESEED: u64 = 3_000_000_000;

fn has_rdrand() -> bool {
    // 0: not asked yet (CPUID leaves the virtual machine).
    static HAS: AtomicU8 = AtomicU8::new(0);
    match HAS.load(Ordering::Relaxed) {
        0 => {
            let has = core::arch::x86_64::__cpuid(1).ecx & (1 << 30) != 0;
            HAS.store(1 + has as u8, Ordering::Relaxed);
            has
        }
        v => v == 2,
    }
}

fn rdrand() -> Option<u64> {
    for _ in 0..10 {
        let v: u64;
        let ok: u8;
        unsafe { core::arch::asm!("rdrand {}", "setc {}", out(reg) v, out(reg_byte) ok) };
        if ok != 0 {
            return Some(v);
        }
    }
    None
}

/// Leave nothing of a used key on the stack.
fn wipe(v: &mut [u32]) {
    for w in v {
        unsafe { core::ptr::write_volatile(w, 0) };
    }
}

/// One ChaCha20 block (RFC 8439).
fn block(key: &[u32; 8], counter: u32, nonce: [u32; 3]) -> [u32; 16] {
    let mut s = [0u32; 16];
    s[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
    s[4..12].copy_from_slice(key);
    s[12] = counter;
    s[13..].copy_from_slice(&nonce);
    let mut x = s;
    let mut quarter = |a: usize, b: usize, c: usize, d: usize| {
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(16);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(12);
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(8);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(7);
    };
    for _ in 0..10 {
        quarter(0, 4, 8, 12);
        quarter(1, 5, 9, 13);
        quarter(2, 6, 10, 14);
        quarter(3, 7, 11, 15);
        quarter(0, 5, 10, 15);
        quarter(1, 6, 11, 12);
        quarter(2, 7, 8, 13);
        quarter(3, 4, 9, 14);
    }
    for (x, s) in x.iter_mut().zip(s) {
        *x = x.wrapping_add(s);
    }
    x
}

impl Rng {
    /// Make the next key depend on `v` as well as on this one.
    fn mix(&mut self, v: [u32; 8]) {
        for (k, v) in self.key.iter_mut().zip(v) {
            *k ^= v;
        }
        // A nonce that output never uses.
        let mut b = block(&self.key, 0, [1, 0, 0]);
        self.key.copy_from_slice(&b[..8]);
        wipe(&mut b);
    }

    fn reseed(&mut self, now: u64) {
        let mut v = [0u32; 8];
        for p in v.chunks_mut(2) {
            let r = has_rdrand().then(rdrand).flatten().unwrap_or(0) ^ rdtsc();
            (p[0], p[1]) = (r as u32, (r >> 32) as u32);
        }
        self.mix(v);
        wipe(&mut v);
        self.seeded = now.max(1);
    }

    /// A key for one caller, and 32 random bytes; what gave them is gone.
    fn take(&mut self) -> [u32; 8] {
        let now = rdtsc();
        if self.seeded == 0 || now.wrapping_sub(self.seeded) > RESEED {
            self.reseed(now);
        }
        let mut b = block(&self.key, 0, [0; 3]);
        self.key.copy_from_slice(&b[..8]);
        let mut out = [0; 8];
        out.copy_from_slice(&b[8..]);
        wipe(&mut b);
        out
    }
}

pub fn random_u64() -> u64 {
    let v = RNG.lock().take();
    v[0] as u64 | (v[1] as u64) << 32
}

pub fn fill_random(buf: &mut [u8]) {
    let mut key = RNG.lock().take();
    let put = |words: &[u32], to: &mut [u8]| {
        for (w, c) in words.iter().zip(to.chunks_mut(4)) {
            c.copy_from_slice(&w.to_le_bytes()[..c.len()]);
        }
    };
    if buf.len() <= 32 {
        put(&key, buf);
    } else {
        for (i, c) in buf.chunks_mut(64).enumerate() {
            put(&block(&key, i as u32, [0; 3]), c);
        }
    }
    wipe(&mut key);
}

/// Bytes written to the random devices.
pub fn add_entropy(buf: &[u8]) {
    for part in buf.chunks(32) {
        let mut v = [0u32; 8];
        for (v, c) in v.iter_mut().zip(part.chunks(4)) {
            let mut w = [0; 4];
            w[..c.len()].copy_from_slice(c);
            *v = u32::from_le_bytes(w);
        }
        // Locked anew each time: others needn't wait for a large write.
        RNG.lock().mix(v);
    }
}

pub fn reseed() {
    RNG.lock().reseed(rdtsc());
}

/// RFC 8439, 2.3.2.
pub fn ktest() {
    let key = core::array::from_fn(|i| {
        let b = i as u32 * 4;
        b | (b + 1) << 8 | (b + 2) << 16 | (b + 3) << 24
    });
    let want = [
        0xe4e7_f110,
        0x1559_3bd1,
        0x1fdd_0f50,
        0xc471_20a3,
        0xc7f4_d1c7,
        0x0368_c033,
        0x9aaa_2204,
        0x4e6c_d4c3,
        0x4664_82d2,
        0x09aa_9f07,
        0x05d7_c214,
        0xa202_8bd9,
        0xd19c_12b5,
        0xb94e_16de,
        0xe883_d0cb,
        0x4e3c_50a2,
    ];
    assert_eq!(block(&key, 1, [0x0900_0000, 0x4a00_0000, 0]), want);
    let mut r = Rng {
        key,
        seeded: u64::MAX,
    };
    r.mix([0; 8]);
    let mixed = r.key;
    r.seeded = rdtsc();
    let (x, y) = (r.take(), r.take());
    assert!(mixed != key && x != y && r.key != mixed && r.key != x);
    let (mut a, mut b) = ([0u8; 100], [0u8; 100]);
    fill_random(&mut a);
    fill_random(&mut b);
    assert!(a != b && a[..50] != a[50..] && a[96..] != [0; 4]);
}
