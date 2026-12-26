//! Performance limits the user can change in Advanced settings. Each limit is a semaphore
//! or a size read at use, so a change applies within a few seconds without a restart.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::sync::Semaphore;

pub const HTML_MB_DEFAULT: u32 = 64;
pub const HTML_MB_RANGE: (u32, u32) = (8, 256);
pub const US_PARALLEL_DEFAULT: u32 = 6;
pub const US_PARALLEL_RANGE: (u32, u32) = (1, 16);
pub const FILTER_CONNS_DEFAULT: u32 = 512;
pub const FILTER_CONNS_RANGE: (u32, u32) = (64, 2048);
pub const WATCHDOG_CHECKS_DEFAULT: u32 = 2;
pub const WATCHDOG_CHECKS_RANGE: (u32, u32) = (2, 10);

pub fn clamp(v: u32, (lo, hi): (u32, u32)) -> u32 {
    v.clamp(lo, hi)
}

/// A semaphore whose size can change while permits are held: growing adds permits, shrinking
/// forgets free ones now and the rest as they come back.
pub struct Resizable {
    init: usize,
    sem: OnceLock<Arc<Semaphore>>,
    size: AtomicUsize,
    owed: AtomicUsize,
}

impl Resizable {
    const fn new(size: usize) -> Self {
        Resizable {
            init: size,
            sem: OnceLock::new(),
            size: AtomicUsize::new(size),
            owed: AtomicUsize::new(0),
        }
    }

    fn raw(&self) -> &Arc<Semaphore> {
        self.sem.get_or_init(|| Arc::new(Semaphore::new(self.init)))
    }

    pub fn sem(&self) -> &Arc<Semaphore> {
        self.settle();
        self.raw()
    }

    pub fn size(&self) -> usize {
        self.size.load(Ordering::Relaxed)
    }

    fn settle(&self) {
        if self.owed.load(Ordering::Relaxed) == 0 {
            return;
        }
        // Take the whole debt, so two callers never forget the same permit.
        let take = self.owed.swap(0, Ordering::AcqRel);
        if take > 0 {
            let got = self.raw().forget_permits(take);
            if got < take {
                self.owed.fetch_add(take - got, Ordering::AcqRel);
            }
        }
    }

    pub fn resize(&self, new: usize) {
        let old = self.size.swap(new, Ordering::Relaxed);
        if new > old {
            let mut add = new - old;
            // Cancel a shrink that is still owed before adding permits.
            let mut cur = self.owed.load(Ordering::Acquire);
            loop {
                let cancel = cur.min(add);
                match self.owed.compare_exchange_weak(
                    cur,
                    cur - cancel,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        add -= cancel;
                        break;
                    }
                    Err(now) => cur = now,
                }
            }
            if add > 0 {
                self.raw().add_permits(add);
            }
        } else if new < old {
            self.owed.fetch_add(old - new, Ordering::AcqRel);
            self.settle();
        }
    }
}

/// KiB of page bodies buffered for injection at once.
pub static HTML_KIB: Resizable = Resizable::new(HTML_MB_DEFAULT as usize * 1024);
/// Userscript text requests in flight at once.
pub static US_PARALLEL: Resizable = Resizable::new(US_PARALLEL_DEFAULT as usize);
/// HTTPS connections filtered at once (more are tunnelled untouched).
pub static FILTER_CONNS: Resizable = Resizable::new(FILTER_CONNS_DEFAULT as usize);
/// Applies the limits from the config (clamped).
pub fn apply(html_mb: u32, us_parallel: u32, filter_conns: u32) {
    let html = clamp(html_mb, HTML_MB_RANGE) as usize * 1024;
    if HTML_KIB.size() != html {
        HTML_KIB.resize(html);
    }
    let us = clamp(us_parallel, US_PARALLEL_RANGE) as usize;
    if US_PARALLEL.size() != us {
        US_PARALLEL.resize(us);
    }
    let fc = clamp(filter_conns, FILTER_CONNS_RANGE) as usize;
    if FILTER_CONNS.size() != fc {
        FILTER_CONNS.resize(fc);
    }
}

/// Keeps the limits in step with the config (checked every 5 s).
pub fn spawn_watch(cfg: crate::config::SharedConfig) {
    static STARTED: OnceLock<()> = OnceLock::new();
    if STARTED.set(()).is_err() {
        return;
    }
    tokio::spawn(async move {
        loop {
            {
                let c = cfg.read().await;
                apply(
                    c.html_buffer_mb,
                    c.us_parallel_requests,
                    c.max_filtered_conns,
                );
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resize_grows_and_shrinks_with_permits_held() {
        let r = Resizable::new(4);
        let held = r.sem().try_acquire_many(3).unwrap();
        r.resize(2); // 1 free forgotten now, 1 owed
        assert_eq!(r.sem().available_permits(), 0);
        drop(held); // 3 back, 1 owed taken
        assert_eq!(r.sem().available_permits(), 2);
        r.resize(5);
        assert_eq!(r.sem().available_permits(), 5);
        r.resize(1);
        assert_eq!(r.sem().available_permits(), 1);
    }

    #[test]
    fn concurrent_settle_never_drains_the_semaphore() {
        for _ in 0..2000 {
            let r = Arc::new(Resizable::new(8));
            let held = r.sem().try_acquire_many(7).unwrap();
            r.resize(6);
            drop(held);
            let barrier = Arc::new(std::sync::Barrier::new(4));
            let hs: Vec<_> = (0..4)
                .map(|_| {
                    let (r, b) = (r.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        b.wait();
                        let _ = r.sem();
                    })
                })
                .collect();
            for h in hs {
                h.join().unwrap();
            }
            assert_eq!(r.sem().available_permits(), 6);
            assert_eq!(r.owed.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn values_are_clamped() {
        assert_eq!(clamp(1, HTML_MB_RANGE), 8);
        assert_eq!(clamp(9999, FILTER_CONNS_RANGE), 2048);
        assert_eq!(clamp(0, WATCHDOG_CHECKS_RANGE), 2);
    }
}
