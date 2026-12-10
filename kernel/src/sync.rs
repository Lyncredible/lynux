//! Spinlock that disables interrupts while held. A CPU spinning on it
//! still answers TLB shootdown requests.
use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

pub struct SpinLock<T: ?Sized> {
    locked: AtomicBool,
    /// Holding CPU + 1 (0: free).
    holder: AtomicU32,
    /// Where the holder locked it (reported if a CPU spins too long).
    site: core::sync::atomic::AtomicPtr<core::panic::Location<'static>>,
    data: UnsafeCell<T>,
}

unsafe impl<T: ?Sized + Send> Sync for SpinLock<T> {}
unsafe impl<T: ?Sized + Send> Send for SpinLock<T> {}

pub struct SpinLockGuard<'a, T: ?Sized> {
    lock: &'a SpinLock<T>,
    irq_was_enabled: bool,
}

#[inline]
pub fn irq_save() -> bool {
    let flags: u64;
    unsafe { core::arch::asm!("pushfq; pop {}; cli", out(reg) flags) };
    flags & (1 << 9) != 0
}

#[inline]
pub fn irq_restore(enabled: bool) {
    if enabled {
        unsafe { core::arch::asm!("sti") };
    }
}

impl<T> SpinLock<T> {
    pub const fn new(v: T) -> Self {
        SpinLock {
            locked: AtomicBool::new(false),
            holder: AtomicU32::new(0),
            site: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
            data: UnsafeCell::new(v),
        }
    }
}

impl<T: ?Sized> SpinLock<T> {
    #[track_caller]
    pub fn lock(&self) -> SpinLockGuard<'_, T> {
        let irq = irq_save();
        let me = crate::smp::cpu_id() + 1;
        let mut spins = 0u64;
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            if self.holder.load(Ordering::Relaxed) == me {
                self.stuck("recursive lock");
            }
            while self.locked.load(Ordering::Relaxed) {
                crate::smp::handle_tlb();
                core::hint::spin_loop();
                spins += 1;
                if spins == 1 << 31 {
                    self.stuck("lock held too long");
                }
            }
        }
        self.holder.store(me, Ordering::Relaxed);
        self.site.store(
            core::panic::Location::caller() as *const _ as *mut _,
            Ordering::Relaxed,
        );
        SpinLockGuard {
            lock: self,
            irq_was_enabled: irq,
        }
    }

    #[track_caller]
    #[cold]
    fn stuck(&self, why: &str) {
        let site = self.site.load(Ordering::Relaxed);
        crate::console::_print_nolock(format_args!(
            "\nspinlock {:p}: {} on CPU {} at {}; held by CPU {} from {}\n",
            self as *const Self as *const u8,
            why,
            crate::smp::cpu_id(),
            core::panic::Location::caller(),
            self.holder.load(Ordering::Relaxed) as i64 - 1,
            if site.is_null() {
                alloc::string::String::from("?")
            } else {
                alloc::format!("{}", unsafe { &*site })
            }
        ));
    }

    /// Lock, unless this CPU holds it already (None then).
    #[track_caller]
    pub fn lock_unless_held(&self) -> Option<SpinLockGuard<'_, T>> {
        let irq = irq_save();
        if self.locked.load(Ordering::Relaxed)
            && self.holder.load(Ordering::Relaxed) == crate::smp::cpu_id() + 1
        {
            irq_restore(irq);
            return None;
        }
        irq_restore(irq);
        Some(self.lock())
    }

    #[track_caller]
    pub fn try_lock(&self) -> Option<SpinLockGuard<'_, T>> {
        let irq = irq_save();
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            self.holder
                .store(crate::smp::cpu_id() + 1, Ordering::Relaxed);
            self.site.store(
                core::panic::Location::caller() as *const _ as *mut _,
                Ordering::Relaxed,
            );
            Some(SpinLockGuard {
                lock: self,
                irq_was_enabled: irq,
            })
        } else {
            irq_restore(irq);
            None
        }
    }

    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }

    /// Force unlock (used by panic path only).
    pub unsafe fn force_unlock(&self) {
        self.holder.store(0, Ordering::Relaxed);
        self.locked.store(false, Ordering::Release);
    }
}

impl<T: ?Sized> Deref for SpinLockGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}
impl<T: ?Sized> DerefMut for SpinLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}
impl<T: ?Sized> Drop for SpinLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.holder.store(0, Ordering::Relaxed);
        self.lock.locked.store(false, Ordering::Release);
        irq_restore(self.irq_was_enabled);
    }
}

impl<T: Default> Default for SpinLock<T> {
    fn default() -> Self {
        SpinLock::new(T::default())
    }
}
