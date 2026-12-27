use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const EPOCH_MS: u64 = 1_704_067_200_000;
const WORKER_BITS: u64 = 10;
const SEQUENCE_BITS: u64 = 12;
const MAX_SEQUENCE: u64 = (1 << SEQUENCE_BITS) - 1;
const MAX_WORKER: u64 = (1 << WORKER_BITS) - 1;

struct SnowflakeState {
    worker: u64,
    last_ms: u64,
    sequence: u64,
}

fn state() -> &'static Mutex<SnowflakeState> {
    static STATE: OnceLock<Mutex<SnowflakeState>> = OnceLock::new();
    STATE.get_or_init(|| {
        let worker = {
            let mut bytes = [0u8; 2];
            let _ = getrandom::getrandom(&mut bytes);
            u16::from_le_bytes(bytes) as u64 & MAX_WORKER
        };
        Mutex::new(SnowflakeState {
            worker,
            last_ms: 0,
            sequence: 0,
        })
    })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(EPOCH_MS)
        .max(EPOCH_MS)
}

pub fn next_subscription_id() -> String {
    let mut guard = state().lock().unwrap_or_else(|error| error.into_inner());
    let now = now_ms();
    if now > guard.last_ms {
        guard.last_ms = now;
        guard.sequence = 0;
    } else {
        guard.sequence += 1;
        if guard.sequence > MAX_SEQUENCE {
            loop {
                std::thread::sleep(Duration::from_millis(1));
                let next = now_ms();
                if next > guard.last_ms {
                    guard.last_ms = next;
                    guard.sequence = 0;
                    break;
                }
            }
        }
    }
    let value = ((guard.last_ms - EPOCH_MS) << (WORKER_BITS + SEQUENCE_BITS))
        | (guard.worker << SEQUENCE_BITS)
        | guard.sequence;
    value.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn generates_unique_increasing_ids() {
        let mut seen = HashSet::new();
        let mut last = String::new();
        for _ in 0..200 {
            let id = next_subscription_id();
            assert!(seen.insert(id.clone()), "ID 应唯一");
            assert!(id > last, "ID 应随时间递增");
            last = id;
        }
    }
}
