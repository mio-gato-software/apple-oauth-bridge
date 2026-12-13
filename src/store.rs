use crate::random;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

// One instance, short-lived grants. Consuming a grant and checking expiry
// happen while the caller holds the same lock.
pub struct Store<T> {
    entries: HashMap<String, (Instant, T)>,
    ttl: Duration,
}

impl<T> Store<T> {
    pub fn new(seconds: u64) -> Self {
        Self {
            entries: HashMap::new(),
            ttl: Duration::from_secs(seconds),
        }
    }
    pub fn insert(&mut self, value: T) -> Option<String> {
        self.entries
            .retain(|_, (deadline, _)| *deadline > Instant::now());
        if self.entries.len() >= 1024 {
            return None;
        }
        let key = random();
        self.entries
            .insert(key.clone(), (Instant::now() + self.ttl, value));
        Some(key)
    }
    pub fn take_if(&mut self, key: &str, check: impl FnOnce(&T) -> bool) -> Option<T> {
        let (deadline, value) = self.entries.get(key)?;
        if *deadline <= Instant::now() {
            self.entries.remove(key);
            return None;
        }
        if !check(value) {
            return None;
        }
        self.entries.remove(key).map(|(_, v)| v)
    }
}

#[test]
fn expired_is_never_redeemed() {
    let mut store = Store::new(0);
    let key = store.insert(1).unwrap();
    assert!(store.take_if(&key, |_| true).is_none());
}
