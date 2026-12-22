//! Platform power-management / App Nap guards for `scruple-gui`.
//!
//! On macOS, when an application window is hidden, minimized, occluded, or not
//! frontmost, App Nap aggressively throttles the process's CPU scheduling and
//! coalesces timers — stalling RandomX solo mining and P2P block sync.
//! Holding an `NSProcessInfo` activity assertion prevents App Nap (and, while
//! actively mining, prevents idle system sleep so mining continues until the
//! user explicitly stops it).

#[cfg(target_os = "macos")]
mod imp {
    use objc2::rc::Retained;
    use objc2::runtime::{NSObjectProtocol, ProtocolObject};
    use objc2_foundation::{NSActivityOptions, NSProcessInfo, NSString};

    /// RAII guard for a macOS `NSProcessInfo` activity assertion.
    ///
    /// Note: `Retained<ProtocolObject<dyn NSObjectProtocol>>` is `!Send`, so
    /// construct this guard directly on the thread that owns the activity
    /// (e.g., inside the miner worker thread or on the main UI thread).
    /// `NSProcessInfo` itself is thread-safe (`Send + Sync`).
    pub struct ActivityGuard {
        token: Retained<ProtocolObject<dyn NSObjectProtocol>>,
    }

    impl ActivityGuard {
        fn begin(options: NSActivityOptions, reason: &str) -> Self {
            let process_info = NSProcessInfo::processInfo();
            let reason_ns = NSString::from_str(reason);
            let token = process_info.beginActivityWithOptions_reason(options, &reason_ns);
            Self { token }
        }

        /// Prevent App Nap, timer coalescing, and idle system sleep while
        /// RandomX solo mining is active (display may still sleep).
        pub fn begin_mining() -> Self {
            Self::begin(
                NSActivityOptions::UserInitiated | NSActivityOptions::LatencyCritical,
                "Scruple RandomX solo mining in progress",
            )
        }

        /// Prevent App Nap while the embedded full node is running so P2P sync
        /// and local JSON-RPC stay responsive in the background, while still
        /// allowing idle system sleep when not mining.
        pub fn begin_node() -> Self {
            Self::begin(
                NSActivityOptions::UserInitiatedAllowingIdleSystemSleep,
                "Scruple embedded full node P2P sync and RPC",
            )
        }
    }

    impl Drop for ActivityGuard {
        fn drop(&mut self) {
            let process_info = NSProcessInfo::processInfo();
            // SAFETY: `self.token` was returned by `beginActivityWithOptions:reason:`
            // on `NSProcessInfo::processInfo()` and has not been ended yet.
            unsafe {
                process_info.endActivity(&self.token);
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    /// No-op RAII power-management guard on non-macOS targets.
    pub struct ActivityGuard;

    impl ActivityGuard {
        pub fn begin_mining() -> Self {
            Self
        }

        pub fn begin_node() -> Self {
            Self
        }
    }
}

pub use imp::ActivityGuard;

#[cfg(test)]
mod tests {
    use super::ActivityGuard;

    #[test]
    fn activity_guards_begin_and_drop_cleanly_on_main_and_worker_threads() {
        let _node_guard = ActivityGuard::begin_node();
        let handle = std::thread::spawn(|| {
            let _mining_guard = ActivityGuard::begin_mining();
        });
        handle.join().expect("worker thread activity guard");
    }
}
