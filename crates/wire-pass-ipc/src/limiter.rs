use crate::error::IpcError;
use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};

pub struct DomainRateLimiter {
    max_distinct_domains: usize,
    window: Duration,
    max_total_requests: usize,
    events: VecDeque<(Instant, String)>,
    tripped: bool,
}

impl DomainRateLimiter {
    pub fn new(max_distinct_domains: usize, window: Duration, max_total_requests: usize) -> Self {
        Self {
            max_distinct_domains,
            window,
            max_total_requests,
            events: VecDeque::new(),
            tripped: false,
        }
    }

    pub fn is_tripped(&self) -> bool {
        self.tripped
    }

    pub fn reset(&mut self) {
        self.events.clear();
        self.tripped = false;
    }

    pub fn record(&mut self, domain: &str) -> Result<(), IpcError> {
        if self.tripped {
            return Err(IpcError::CircuitTripped {
                distinct_domains: self.max_distinct_domains + 1,
            });
        }
        let now = Instant::now();
        while let Some((ts, _)) = self.events.front() {
            if now.duration_since(*ts) > self.window {
                self.events.pop_front();
            } else {
                break;
            }
        }
        let normalized = domain.trim().to_ascii_lowercase();
        self.events.push_back((now, normalized));

        if self.events.len() > self.max_total_requests {
            return Err(IpcError::RateLimited);
        }

        let distinct: HashSet<&str> = self.events.iter().map(|(_, d)| d.as_str()).collect();
        if distinct.len() > self.max_distinct_domains {
            self.tripped = true;
            return Err(IpcError::CircuitTripped {
                distinct_domains: distinct.len(),
            });
        }
        Ok(())
    }
}
