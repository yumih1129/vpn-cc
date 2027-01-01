mod cycle;
mod state;

use std::sync::Arc;

use crate::core::MihomoCore;
use crate::store::lock_store;

pub use state::{clear_state, read_state, state_file_path, write_state, FailoverState};
pub(crate) use state::acquire_commit_lock;
pub(crate) use cycle::{run_cycle, run_cycle_reuse};
#[cfg(test)]
use cycle::decide_role;
#[cfg(test)]
use state::ActiveRole;

pub fn check_interval_secs(refresh_minutes: u32) -> u64 {
    u64::from(refresh_minutes.max(1)) * 60
}

pub(crate) fn should_recover_core(core: &Arc<MihomoCore>) -> bool {
    let store = core.store();
    let settings_path = {
        let guard = lock_store(&store);
        guard.file_path().to_path_buf()
    };
    let state = read_state(&settings_path);
    state.switch_failed || state.migration_failed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failover_interval_tracks_delay_test_minutes() {
        assert_eq!(check_interval_secs(15), 15 * 60);
        assert_eq!(check_interval_secs(30), 30 * 60);
        assert_eq!(check_interval_secs(60), 60 * 60);
    }

    #[test]
    fn alert_signature_ignores_timestamp_changes() {
        let mut first = FailoverState {
            both_unavailable: true,
            message: Some("默认节点与备用节点均不可用，当前核心网络不可用".to_string()),
            updated_at: Some("2026-12-30T00:00:00Z".to_string()),
            ..FailoverState::default()
        };
        let first_signature = first.alert_signature();
        first.updated_at = Some("2026-12-30T00:00:01Z".to_string());
        assert_eq!(first_signature, first.alert_signature());
        assert!(first_signature.is_some());
        first.both_unavailable = false;
        first.message = None;
        assert_eq!(first.alert_signature(), None);
    }

    #[test]
    fn decides_expected_failover_and_recovery_roles() {
        assert_eq!(
            decide_role(ActiveRole::Default, false, true),
            (ActiveRole::Backup, false)
        );
        assert_eq!(
            decide_role(ActiveRole::Backup, true, true),
            (ActiveRole::Default, false)
        );
        assert_eq!(
            decide_role(ActiveRole::Backup, true, false),
            (ActiveRole::Default, false)
        );
        assert_eq!(
            decide_role(ActiveRole::Backup, false, false),
            (ActiveRole::Backup, true)
        );
        assert_eq!(
            decide_role(ActiveRole::Default, true, true),
            (ActiveRole::Default, false)
        );
        assert_eq!(
            decide_role(ActiveRole::Default, false, false),
            (ActiveRole::Default, true)
        );
    }
}
