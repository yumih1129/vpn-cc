use clap::Parser;
use vpn_cc::cli::{self, Cli};

fn load_env_file(path: &std::path::Path) {
    let Ok(content) = std::fs::read_to_string(path) else {
        return;
    };
    let config_file = vpn_cc::paths::config_file();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim().trim_matches('"').trim_matches('\'');
        if !key.is_empty() && std::env::var_os(key).is_none() {
            std::env::set_var(key, value);
            if path == config_file.as_path() {
                vpn_cc::paths::mark_config_env_key(key);
            }
        }
    }
}

fn load_env_files() {
    let mut candidates = vec![
        vpn_cc::paths::layout_root().join(".env"),
        vpn_cc::paths::config_file(),
    ];
    if vpn_cc::paths::is_dev_build_exe() {
        candidates.insert(0, vpn_cc::paths::manifest_dir().join(".env"));
    }
    candidates.dedup();
    for path in candidates {
        load_env_file(&path);
    }
}

fn main() {
    load_env_files();
    let cli = Cli::parse();
    if let Some(dir) = &cli.data_dir {
        std::env::set_var("RELAYSCOPE_DATA_DIR", dir);
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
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
