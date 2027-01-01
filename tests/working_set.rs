//! On Windows the page table makes room in the process's working set before
//! it gives up on a lock (decision 0004; Lockdown D676).
//!
//! One test function on purpose: this binary runs nothing else, so the
//! process-wide counts and limits it reads are not moved by another test.
//! On Linux and macOS the same locks run under the system's own limit,
//! where a refusal is counted as before.

use ecosystem_identity::memlock::{self, PageLock};

/// The process's minimum and maximum working set, and its flags.
#[cfg(windows)]
fn limits() -> (usize, usize, u32) {
    use windows_sys::Win32::System::Memory::GetProcessWorkingSetSizeEx;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    let (mut min, mut max, mut flags) = (0usize, 0usize, 0u32);
    // SAFETY: fills the three values for this process.
    let ok =
        unsafe { GetProcessWorkingSetSizeEx(GetCurrentProcess(), &mut min, &mut max, &mut flags) };
    assert_ne!(ok, 0, "GetProcessWorkingSetSizeEx");
    (min, max, flags)
}

#[test]
fn a_full_working_set_is_raised_before_a_lock_is_refused() {
    let page = memlock::page_size();
    let start = memlock::report();
    #[cfg(windows)]
    let (min0, max0, flags0) = limits();

    // Many small locks, far past the 42 or so pages Windows starts with:
    // the burst of its own keys that D676 says would have been refused.
    let small: Vec<Vec<u8>> = (0..300).map(|_| vec![1u8; page]).collect();
    let locks: Vec<_> = small.iter().filter_map(|b| PageLock::of(b)).collect();
    let r = memlock::report();
    assert_eq!(
        r.refused - start.refused,
        (small.len() - locks.len()) as u64,
        "every lock not held was counted"
    );
    #[cfg(windows)]
    {
        assert_eq!(r.refused, 0, "every one locked, and none counted first");
        let (min, max, flags) = limits();
        assert_eq!(min, min0 + memlock::working_set_room(), "read back");
        assert!(min > min0 && max - min >= max0 - min0, "{min} {max}");
        assert_eq!(flags & 1, 0, "the minimum stays soft");
        assert_eq!(flags & 1, flags0 & 1);
    }
    drop(locks);

    // One large lock, then its release gives the room back.
    let big = vec![2u8; 8 * 1024 * 1024];
    let lock = PageLock::of(&big);
    #[cfg(windows)]
    {
        assert!(lock.is_some(), "8 MiB fits under the bound");
        assert_eq!(memlock::report().refused, 0);
        assert!(memlock::working_set_room() >= big.len() / 2);
    }
    drop(lock);
    assert_eq!(memlock::report().pages_locked, 0, "nothing is held");
    #[cfg(windows)]
    {
        let (min, _, _) = limits();
        assert_eq!(min, min0 + memlock::working_set_room());
        assert!(memlock::working_set_room() <= 1024 * 1024, "given back");
    }

    // Past the bound: refused, counted once, nothing held, still usable.
    #[cfg(windows)]
    {
        let huge = vec![3u8; memlock::WORKING_SET_BOUND + 8 * 1024 * 1024];
        assert!(PageLock::of(&huge).is_none());
        let r = memlock::report();
        assert_eq!((r.refused, r.pages_locked), (1, 0));
        assert!(memlock::working_set_room() <= 1024 * 1024);
        assert_eq!(huge[huge.len() - 1], 3);
    }
}
