//! Dynamically resizable async concurrency limiter.
//!
//! Used for storage operations and FFmpeg jobs. Lowering the limit takes
//! effect for new waiters immediately; already-running permit holders finish
//! normally (operations are short or individually cancellable).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub struct ResizableSemaphore {
    sem: RwLock<Arc<Semaphore>>,
    limit: AtomicUsize,
}

impl std::fmt::Debug for ResizableSemaphore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResizableSemaphore")
            .field("limit", &self.limit())
            .finish()
    }
}

impl ResizableSemaphore {
    pub fn new(limit: usize) -> Self {
        let limit = limit.max(1);
        Self {
            sem: RwLock::new(Arc::new(Semaphore::new(limit))),
            limit: AtomicUsize::new(limit),
        }
    }

    pub fn limit(&self) -> usize {
        self.limit.load(Ordering::Relaxed)
    }

    pub fn set_limit(&self, limit: usize) {
        let limit = limit.max(1);
        let mut guard = self.sem.write().unwrap_or_else(|e| e.into_inner());
        *guard = Arc::new(Semaphore::new(limit));
        self.limit.store(limit, Ordering::Relaxed);
    }

    /// Wait for a permit. Returns `None` when the limiter was closed, which
    /// only happens during shutdown.
    pub async fn acquire(&self) -> Option<OwnedSemaphorePermit> {
        let sem = self.sem.read().unwrap_or_else(|e| e.into_inner()).clone();
        sem.acquire_owned().await.ok()
    }
}
