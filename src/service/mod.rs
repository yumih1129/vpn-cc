pub mod control;
pub mod dto;

pub use crate::runtime::schedule as scheduler;
pub use control::{ConfigPatch, ControlService, ProbePatch};
pub use dto::{
    ConfigSnapshot, CoreInfo, DaemonDto, DashboardSnapshot, DelayTestProgressDto, GeoDto,
    GeoFileDto, Job, LanDto, MirrorProbeDto, PlatformDto, ServiceEvent, StatusSnapshot,
    SubscriptionDto, SubscriptionEntryDto, SubscriptionRefreshProgressDto, Toast, TrafficPoint,
    TrafficSnapshot, WebDto,
};

pub(crate) use control::{
    configure_download_command, handle_switch_request, reload_and_restart,
    terminate_download_tree_verified,
};

#[cfg(windows)]
pub(crate) use control::{assign_process_job, ProcessJobHandle};
