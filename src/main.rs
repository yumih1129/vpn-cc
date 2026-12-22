use clap::Parser;
use vpn_cc::cli::{self, Cli};

fn load_env_file(path: &std::path::Path) {
    let Ok(content) = std::fs::read_to_string(path) else {
        return;
    };
    let mut entries: Vec<(String, Option<String>)> = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() {
            continue;
        }
        let value = value.trim().trim_matches('"').trim_matches('\'');
        let value = if value.is_empty() {
            None
        } else {
            Some(value.to_string())
        };
        if let Some(entry) = entries
            .iter_mut()
            .find(|(existing, _)| existing.as_str() == key)
        {
            entry.1 = value;
        } else {
            entries.push((key.to_string(), value));
        }
    }
    let values = entries
        .into_iter()
        .filter_map(|(key, value)| value.map(|value| (key, value)));
    for (key, value) in values {
        let can_set = match std::env::var_os(&key) {
            None => true,
            Some(current) => current.is_empty(),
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
