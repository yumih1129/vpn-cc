use clap::Parser;
use vpn_cc::cli::{self, Cli};

fn load_env_file(path: &std::path::Path) {
    let Ok(content) = std::fs::read_to_string(path) else {
        return;
    };
    let mut entries: Vec<(String, Option<String>)> = Vec::new();
    for line in content.lines() {
        let Some((key, value)) = vpn_cc::paths::parse_env_entry(line) else {
            continue;
        };
        let value = if value.is_empty() { None } else { Some(value) };
        if let Some(entry) = entries.iter_mut().find(|(existing, _)| existing == &key) {
            entry.1 = value;
        } else {
            entries.push((key, value));
        }
    }
    let values = entries
        .into_iter()
        .filter_map(|(key, value)| value.map(|value| (key, value)));
    for (key, value) in values {
        let can_set = match std::env::var_os(&key) {
            None => true,
            Some(current) => current.to_string_lossy().trim().is_empty(),
        };
        if can_set {
            std::env::set_var(&key, value);
            vpn_cc::paths::mark_env_file_key(&key);
        }
    }
}

fn load_env_files() {
    for path in vpn_cc::paths::env_file_paths() {
        load_env_file(&path);
    }
}

fn absolute_path(path: std::path::PathBuf) -> std::path::PathBuf {
    if path.is_absolute() {
        return path;
    }
    std::env::current_dir()
        .map(|cwd| cwd.join(&path))
        .unwrap_or(path)
}

fn main() {
    if vpn_cc::helper::run_helper_if_requested() {
        return;
    }
    let mut cli = Cli::parse();
    if !matches!(cli.command.as_ref(), Some(cli::Command::Storage { .. })) {
        vpn_cc::storage::auto_migrate_legacy();
    }
    load_env_files();
    if let Some(path) = cli.core_path.take() {
        let path = absolute_path(path);
        std::env::set_var("MIHOMO_PATH", &path);
        vpn_cc::paths::mark_explicit_env_key("MIHOMO_PATH");
        cli.core_path = Some(path);
    } else if let Some(path) = vpn_cc::paths::effective_mihomo_path_env() {
        std::env::set_var("MIHOMO_PATH", absolute_path(path.into()));
    }
    let data_dir = cli.data_dir.clone().or_else(|| {
        std::env::var_os("RELAYSCOPE_DATA_DIR")
            .map(std::path::PathBuf::from)
            .filter(|value| !value.to_string_lossy().trim().is_empty())
    });
    if let Some(dir) = data_dir.filter(|dir| !dir.as_os_str().is_empty()) {
        std::env::set_var("RELAYSCOPE_DATA_DIR", absolute_path(dir));
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("错误：无法初始化异步运行时：{error}");
            std::process::exit(1);
        }
    };
    if let Err(error) = runtime.block_on(cli::run(cli)) {
        eprintln!("错误：{}", error.message);
        std::process::exit(1);
    }
}
