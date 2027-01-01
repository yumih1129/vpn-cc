pub(crate) fn requeue_control_request_if_empty(path: &std::path::Path, owner: u32) {
    let _ = crate::daemon::write_request_if_absent(path, owner);
}

pub(crate) async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let terminate = signal(SignalKind::terminate());
        let hangup = signal(SignalKind::hangup());
        let interrupt = signal(SignalKind::interrupt());
        if let (Ok(mut terminate), Ok(mut hangup), Ok(mut interrupt)) =
            (terminate, hangup, interrupt)
        {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = hangup.recv() => {}
                _ = interrupt.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
