use std::sync::{Arc, Mutex};

use ratatui::backend::{Backend, TestBackend};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::style::{Color, Modifier};
use ratatui::Terminal;

use vpn_cc::app::{
    App, AppCommand, ConfirmAction, CoreField, SortMode, StatusFilter, SubscriptionField,
    ToastLevel, View,
};
use vpn_cc::config::{ProxyMode, PublicNode};
use vpn_cc::core::{ConnectionRow, Connections, CoreOptions, LogEntry, MihomoCore};
use vpn_cc::editor;
use vpn_cc::paths;
use vpn_cc::store::Store;
use vpn_cc::subscription::parse_subscription;
use vpn_cc::ui::layout;
use vpn_cc::ui::theme::{Theme, ThemeKind};

fn render(app: &mut App) -> Terminal<TestBackend> {
    render_sized(app, 100, 40)
}
static CORE_LAYOUT_LOCK: Mutex<()> = Mutex::new(());

fn lock_core_layout() -> std::sync::MutexGuard<'static, ()> {
    CORE_LAYOUT_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn set_core_executable(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path)
            .expect("读取核心文件权限")
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).expect("设置核心文件可执行权限");
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn write_core_file(path: &std::path::Path, bytes: &[u8]) {
    std::fs::write(path, bytes).expect("写入核心文件");
    set_core_executable(path);
}

struct CoreFileGuard {
    path: std::path::PathBuf,
    backup: Option<Vec<u8>>,
}

impl CoreFileGuard {
    fn new(path: std::path::PathBuf) -> Self {
        let backup = std::fs::read(&path).ok();
        let _ = std::fs::remove_file(&path);
        Self { path, backup }
    }
}

impl Drop for CoreFileGuard {
    fn drop(&mut self) {
        match &self.backup {
            Some(bytes) => {
                if let Some(parent) = self.path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::write(&self.path, bytes);
                set_core_executable(&self.path);
            }
            None => {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

fn render_sized(app: &mut App, width: u16, height: u16) -> Terminal<TestBackend> {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("创建测试终端");
    terminal
        .draw(|frame| layout::render(frame, app))
        .expect("绘制界面");
    terminal
}

fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
    let buffer = terminal.backend().buffer();
    let area = buffer.area;
    let mut text = String::new();
    for y in 0..area.height {
        for x in 0..area.width {
            text.push_str(buffer[(x, y)].symbol());
        }
        text.push('\n');
    }
    text
}

fn compact(text: &str) -> String {
    text.chars().filter(|ch| !ch.is_whitespace()).collect()
}

fn row_text(terminal: &Terminal<TestBackend>, y: u16) -> String {
    let buffer = terminal.backend().buffer();
    let area = buffer.area;
    (0..area.width)
        .map(|x| buffer[(x, y)].symbol().to_string())
        .collect()
}

fn locate_row(terminal: &Terminal<TestBackend>, y: u16, needle: &str) -> Option<u16> {
    let buffer = terminal.backend().buffer();
    let area = buffer.area;
    let target: Vec<char> = needle.chars().filter(|ch| !ch.is_whitespace()).collect();
    let mut cells: Vec<(char, u16)> = Vec::new();
    for x in 0..area.width {
        for ch in buffer[(x, y)].symbol().chars() {
            if !ch.is_whitespace() {
                cells.push((ch, x));
            }
        }
    }
    if cells.len() < target.len() {
        return None;
    }
    (0..=cells.len() - target.len())
        .find(|&start| {
            cells[start..start + target.len()]
                .iter()
                .map(|(ch, _)| *ch)
                .eq(target.iter().copied())
        })
        .map(|start| cells[start].1)
}

fn locate(terminal: &Terminal<TestBackend>, needle: &str) -> Option<(u16, u16)> {
    let height = terminal.backend().buffer().area.height;
    (0..height).find_map(|y| locate_row(terminal, y, needle).map(|x| (x, y)))
}

#[test]
fn renders_two_column_layout_with_all_panels() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-ui-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);

    let terminal = render(&mut app);
    let text = buffer_text(&terminal);
    let compact_text = compact(&text);
    for expected in [
        "导航",
        "VPN-CC操作台",
        "配置",
        "运行总览1",
        "代理节点2",
        "连接监控3",
        "订阅管理4",
        "核心管理5",
        "状态",
        "代理模式：",
        "全局模式",
        "运行状态：",
        "未运行",
        "启动/停止核心",
    ] {
        assert!(
            compact_text.contains(expected),
            "缺少内容：{expected}\n{text}"
        );
    }
    assert!(
        !compact_text.contains(concat!("v", env!("CARGO_PKG_VERSION"))),
        "左上不应显示版本号\n{text}"
    );
    assert!(
        !compact_text.contains("Mihomo本地代理控制台"),
        "左上不应显示副标题\n{text}"
    );
    assert!(!compact_text.contains('█'), "左上不应显示块状 Logo\n{text}");
    {
        let buffer = terminal.backend().buffer();
        let mut left_text = String::new();
        for y in 0..buffer.area.height {
            for x in 0..28u16 {
                left_text.push_str(buffer[(x, y)].symbol());
            }
        }
        let left_compact = compact(&left_text);
        assert!(
            left_compact.contains("本地代理："),
            "状态面板应显示本地代理\n{left_text}"
        );
        assert!(
            !left_compact.contains("系统代理"),
            "状态面板不应显示系统代理\n{left_text}"
        );
        assert!(
            !left_compact.contains("核心版本"),
            "状态面板不应显示核心版本\n{left_text}"
        );
    }
    let cells = terminal.backend().buffer();
    assert_eq!(cells[(2, 1)].symbol(), " ");
    assert_eq!(cells[(2, 2)].symbol(), "V");
    assert_eq!(cells[(2, 2)].fg, app.theme.accent, "操作台标识应为强调色");
    assert_eq!(cells[(2, 3)].symbol(), " ");
    for (expected, y) in [("1", 5u16), ("2", 6), ("3", 7), ("4", 10), ("5", 11)] {
        assert_eq!(
            cells[(25, y)].symbol(),
            expected,
            "序号应距面板右缘缩进一格：{expected}"
        );
        assert_eq!(cells[(1, y)].symbol(), " ");
        assert_eq!(cells[(10, y)].symbol(), " ");
        assert_eq!(cells[(24, y)].symbol(), " ");
        assert_eq!(cells[(26, y)].symbol(), " ");
    }
    assert_eq!(cells[(2, 4)].symbol(), "运");
    assert_eq!(cells[(2, 9)].symbol(), "配");
    assert_eq!(
        cells[(20, 5)].bg,
        app.theme.highlight_bg,
        "激活导航行应整行铺选中背景色"
    );
    assert_eq!(
        cells[(26, 5)].bg,
        app.theme.highlight_bg,
        "激活导航行序号列也应铺选中背景色"
    );
    assert_ne!(
        cells[(20, 6)].bg,
        app.theme.highlight_bg,
        "未激活导航行不应整行高亮"
    );

    for view in [
        View::Nodes,
        View::Connections,
        View::Subscription,
        View::Core,
    ] {
        app.view = view;
        let terminal = render(&mut app);
        let text = buffer_text(&terminal);
        let compact_text = compact(&text);
        let title = compact(view.title());
        assert!(
            compact_text.contains(&title),
            "视图标题缺失：{}",
            view.title()
        );
        let hint = match view {
            View::Overview => "启动/停止核心",
            View::Nodes => "全部测速",
            View::Connections => "刷新",
            View::Subscription => "重置默认规则",
            View::Core => "编辑目录/端口",
        };
        assert!(
            compact_text.contains(hint),
            "视图框内操作提示缺失：{}",
            view.title()
        );
        assert!(
            compact_text.contains("状态"),
            "状态区缺失：{}",
            view.title()
        );
        if view == View::Subscription {
            for expected in [
                "订阅地址",
                "代理模式",
                "分流规则",
                "节点探测",
                "探测地址",
                "订阅更新",
                "5分钟",
                "15分钟",
                "30分钟",
                "1小时",
                "关闭",
                "6小时",
                "12小时",
                "24小时",
            ] {
                assert!(
                    compact_text.contains(expected),
                    "订阅管理缺少：{expected}\n{text}"
                );
            }
        }
        if view == View::Core {
            for expected in [
                "核心信息",
                "核心类型：",
                "核心版本：",
                "核心目录：",
                "核心文件：",
                "文件状态",
                "监听端口",
                "进程号",
                "mihomo",
                "xray",
                "sing-box",
                "系统平台",
                "平台类型：",
                "检测时间：",
                "处理器：",
                "运行内存：",
                "核心列表",
                "CDN加速",
                "局域共享",
                "监听地址",
                "防火墙",
                "序号",
                "代理地址",
                "代理状态",
            ] {
                assert!(
                    compact_text.contains(expected),
                    "核心管理缺少：{expected}\n{text}"
                );
            }
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn renders_formal_confirm_dialog() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-dialog-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);

    app.confirm = Some(ConfirmAction::StopCore);
    let terminal = render(&mut app);
    let text = buffer_text(&terminal);
    let compact_text = compact(&text);
    for expected in [
        "停止核心",
        "确认停止本地代理服务？",
        "系统代理将还原为接管前的设置，正在进行的连接会中断。",
        "确认停止[Y/Enter]",
        "取消[N/Esc]",
    ] {
        assert!(
            compact_text.contains(expected),
            "确认弹窗缺少：{expected}\n{text}"
        );
    }

    app.confirm = Some(ConfirmAction::ResetRules);
    let terminal = render(&mut app);
    let text = buffer_text(&terminal);
    let compact_text = compact(&text);
    for expected in [
        "重置默认规则",
        "确认重置为内置默认规则？",
        "当前自定义的分流规则将被丢弃，且无法还原。",
        "确认重置[Y/Enter]",
    ] {
        assert!(
            compact_text.contains(expected),
            "确认弹窗缺少：{expected}\n{text}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stop_dialog_mentions_daemon_host() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-daemon-dialog-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    app.stop_daemon_hosted = true;
    app.confirm = Some(ConfirmAction::StopCore);
    let terminal = render(&mut app);
    let text = buffer_text(&terminal);
    let compact_text = compact(&text);
    for expected in [
        "停止后台服务",
        "确认停止后台托管的代理服务？",
        "vpn-ccstart--daemon重启",
        "确认停止[Y/Enter]",
        "取消[N/Esc]",
    ] {
        assert!(
            compact_text.contains(expected),
            "后台托管确认弹窗缺少：{expected}\n{text}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn node(name: &str, delay: Option<u32>) -> PublicNode {
    PublicNode {
        name: name.to_string(),
        kind: "vmess".to_string(),
        server: "example.com".to_string(),
        port: 443,
        network: "tcp".to_string(),
        tls: false,
        selected: false,
        default: false,
        backup: false,
        delay,
        alive: delay.map(|_| true),
        loss_rate: None,
        jitter: None,
    }
}

#[test]
fn renders_nodes_condition_box_and_latency_sort() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-nodes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    app.nodes = vec![
        node("无延迟", None),
        node("慢节点", Some(320)),
        node("快节点", Some(80)),
    ];
    app.sort = SortMode::Latency;
    let ordered: Vec<String> = app
        .filtered_nodes()
        .iter()
        .map(|index| app.nodes[*index].name.clone())
        .collect();
    assert_eq!(ordered, vec!["快节点", "慢节点", "无延迟"]);

    app.view = View::Nodes;
    let terminal = render(&mut app);
    let text = buffer_text(&terminal);
    let compact_text = compact(&text);
    for expected in [
        "搜索条件",
        "节点：/搜索",
        "协议：全部",
        "排序：延迟升序",
        "状态：全部",
        "2/3",
        "p切换协议",
        "o切换排序",
        "›快节点",
    ] {
        assert!(
            compact_text.contains(expected),
            "节点视图缺少：{expected}\n{text}"
        );
    }
    assert!(
        !text.contains('▶'),
        "节点选择箭头应与 CDN 加速列表一致使用 ›：{text}"
    );
    assert!(
        text.contains("›快"),
        "节点选择箭头应紧贴节点名（箭头与节点之间不留空格）：{text}"
    );
    let wide = render_sized(&mut app, 140, 32);
    let (node_x, node_y) = locate(&wide, "节点：").expect("未找到节点列");
    let protocol_x = locate(&wide, "协议：")
        .map(|(x, _)| x)
        .expect("未找到协议列");
    let (_, header_y) = locate(&wide, "传输/TLS").expect("未找到节点表头");
    let table_protocol_x = locate_row(&wide, header_y, "协议").expect("未找到表头协议列");
    assert_eq!(
        protocol_x, table_protocol_x,
        "搜索条件节点列宽应与节点列表节点列宽一致"
    );
    let buffer = wide.backend().buffer();
    assert_eq!(
        buffer[(node_x - 1, node_y)].symbol(),
        " ",
        "条件框左侧应留 1 列空隙"
    );
    assert_eq!(buffer[(node_x - 2, node_y)].symbol(), "│", "条件框左边框");
    let borders: Vec<u16> = (0..buffer.area.width)
        .filter(|x| buffer[(*x, node_y)].symbol() == "│")
        .collect();
    let cond_right = borders[borders.len() - 2];
    assert_eq!(
        buffer[(cond_right - 1, node_y)].symbol(),
        " ",
        "条件框右侧应留 1 列空隙"
    );
    assert!(
        buffer[(cond_right - 2, node_y)].symbol() != " "
            || buffer[(cond_right - 3, node_y)].symbol() != " ",
        "右侧计数应贴到内边界"
    );
    let wide_text = compact(&buffer_text(&wide));
    assert!(
        wide_text.contains("可用2个·共3个"),
        "宽终端下搜索条件最右侧应显示「可用 N 个 · 共 M 个」\n{wide_text}"
    );

    app.search_active = true;
    let terminal = render(&mut app);
    let text = buffer_text(&terminal);
    assert!(
        compact(&text).contains("节点：Enter确认"),
        "搜索聚焦且无内容时应提示 Enter 确认\n{text}"
    );
    app.node_search = "jp".to_string();
    let mut terminal = render(&mut app);
    let cursor = terminal
        .backend_mut()
        .get_cursor_position()
        .expect("读取光标位置");
    let (search_x, search_y) = locate(&terminal, "节点：").expect("未找到节点列");
    assert_eq!(
        (cursor.x, cursor.y),
        (search_x + 8, search_y),
        "搜索聚焦时光标应停在输入文本末尾（节点： 6 列 + jp 2 列）"
    );
    app.node_search.clear();
    app.search_active = false;

    app.status_filter = StatusFilter::Alive;
    let alive_only: Vec<String> = app
        .filtered_nodes()
        .iter()
        .map(|index| app.nodes[*index].name.clone())
        .collect();
    assert_eq!(alive_only, vec!["快节点", "慢节点"]);
    app.status_filter = StatusFilter::Untested;
    let untested: Vec<String> = app
        .filtered_nodes()
        .iter()
        .map(|index| app.nodes[*index].name.clone())
        .collect();
    assert_eq!(untested, vec!["无延迟"]);
    app.status_filter = StatusFilter::All;

    let mut dead = node("超时节点", None);
    dead.delay = Some(0);
    dead.alive = Some(false);
    app.nodes.push(dead);
    app.sort = SortMode::Latency;
    let ordered: Vec<String> = app
        .filtered_nodes()
        .iter()
        .map(|index| app.nodes[*index].name.clone())
        .collect();
    assert_eq!(
        ordered,
        vec!["快节点", "慢节点", "无延迟", "超时节点"],
        "延迟升序应先列有值节点（升序），超时/无值节点排末尾"
    );

    assert_eq!(SortMode::Default.next(), SortMode::Latency);
    assert_eq!(SortMode::Latency.next(), SortMode::Loss);
    assert_eq!(SortMode::Loss.next(), SortMode::Name);
    assert_eq!(SortMode::Name.next(), SortMode::Default);
    assert_eq!(SortMode::Loss.label(), "丢包升序");

    app.nodes[0].loss_rate = Some(5.0);
    app.nodes[1].loss_rate = Some(0.5);
    app.nodes[2].loss_rate = None;
    app.nodes[3].loss_rate = Some(1.0);
    app.sort = SortMode::Loss;
    let ordered: Vec<String> = app
        .filtered_nodes()
        .iter()
        .map(|index| app.nodes[*index].name.clone())
        .collect();
    assert_eq!(
        ordered,
        vec!["慢节点", "超时节点", "无延迟", "快节点"],
        "丢包升序应按丢包率升序，无丢包数据节点排末尾"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn backup_key_and_three_node_states_render() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-node-roles-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    app.view = View::Nodes;
    let mut default_node = node("默认节点", Some(10));
    default_node.default = true;
    default_node.selected = true;
    let mut backup_node = node("备用节点", Some(20));
    backup_node.backup = true;
    app.nodes = vec![default_node, backup_node, node("候选节点", Some(30))];
    app.node_selected = 1;
    app.status_filter = StatusFilter::All;
    let commands = app.handle_key(KeyEvent::new(KeyCode::Char('b'), KeyModifiers::NONE));
    assert_eq!(
        commands,
        vec![AppCommand::SetBackupNode("备用节点".to_string())],
        "TUI 节点视图按 b 应请求将选中节点设为备用"
    );
    let terminal = render_sized(&mut app, 140, 32);
    let text = buffer_text(&terminal);
    let compact_text = compact(&text);
    for expected in ["●默认节点", "○备用节点", "○候选节点", "b设为备用"] {
        assert!(
            compact_text.contains(expected),
            "节点视图缺少：{expected}\n{text}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn renders_normalized_action_hints() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-hint-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    let hints = [
        (View::Overview, "r 刷新 s 启动/停止核心 c 清理日志"),
        (
            View::Nodes,
            "↑↓ 选择 ←→ 时间范围 / 搜索 Enter 设为默认 b 设为备用 p 切换协议 o 切换排序 f 切换状态 c 清除筛选 t 测速 a 全部测速",
        ),
        (View::Connections, "r 刷新 s 启动/停止核心"),
        (
            View::Subscription,
            "↑↓ 选择 Enter 切换/刷新 a 添加 e 编辑 d 删除 r 刷新选中 R 全部刷新 x 重置默认规则",
        ),
        (
            View::Core,
            "↑↓ 选择 ←→/Enter 切换类型 Enter 编辑目录/端口 s 启动/停止核心",
        ),
    ];
    for (view, hint) in hints {
        app.view = view;
        let terminal = render_sized(&mut app, 140, 32);
        let text = buffer_text(&terminal);
        assert!(
            compact(&text).contains(&compact(hint)),
            "底部提示未规范化：{}\n期望：{}\n实际：{text}",
            view.title(),
            hint
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn aligns_log_messages_after_chain_tags() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-log-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    let mk = |chain: Option<&str>, msg: &str| LogEntry {
        timestamp: "2026-01-01T01:33:41+08:00".to_string(),
        level: "info".to_string(),
        message: msg.to_string(),
        chain: chain.map(|c| c.to_string()),
        epoch: 0,
    };
    app.logs.push_back(mk(Some("PROXY"), "TCP] proxy-line"));
    app.logs.push_back(mk(Some("DIRECT"), "TCP] direct-line"));
    app.logs.push_back(mk(None, "TCP] plain-line"));
    app.view = View::Overview;
    let terminal = render(&mut app);
    let text = buffer_text(&terminal);
    let width = 100usize;
    let cols: Vec<usize> = ["proxy-line", "direct-line", "plain-line"]
        .iter()
        .map(|needle| {
            let idx = text.find(needle).expect("日志行存在");
            let row_start = text[..idx].chars().filter(|c| *c == '\n').count() * (width + 1);
            let pos = text[..idx].chars().count();
            (pos - row_start).saturating_sub("TCP] ".chars().count())
        })
        .collect();
    assert_eq!(
        cols[0], cols[1],
        "PROXY 与 DIRECT 正文起始列应一致：{cols:?}"
    );
    assert_eq!(
        cols[0], cols[2],
        "无链路方式也应保留固定列宽，正文起始列应一致：{cols:?}"
    );
    assert!(
        text.contains("2026-01-01 01:33:41 [INFO]  [PROXY]"),
        "日志应显示完整时间、级别与方式：\n{text}"
    );
    assert!(
        text.contains("[--]"),
        "无链路方式应显示 [--]：\n{text}"
    );
    let row = (0..terminal.backend().buffer().area.height)
        .find(|y| row_text(&terminal, *y).contains("proxy-line"))
        .expect("找到日志行");
    let line = row_text(&terminal, row);
    let info_x = line.find("[INFO]").expect("找到级别标签") as u16;
    let chain_x = line.find("[PROXY]").expect("找到方式标签") as u16;
    let time_x = line.find("2026-01-01 01:33:41").expect("找到时间戳") as u16;
    let buffer = terminal.backend().buffer();
    for x in info_x..info_x + "[INFO]".len() as u16 {
        assert_eq!(
            buffer[(x, row)].bg,
            Color::Reset,
            "级别标签不应带背景色：{line}"
        );
        assert!(
            buffer[(x, row)].modifier.contains(Modifier::BOLD),
            "级别标签应使用粗体：{line}"
        );
        assert!(
            !buffer[(x, row)].modifier.contains(Modifier::REVERSED),
            "级别标签不应使用反色：{line}"
        );
    }
    for x in chain_x..chain_x + "[PROXY]".len() as u16 {
        assert_eq!(
            buffer[(x, row)].bg,
            Color::Reset,
            "方式标签不应带背景色：{line}"
        );
        assert!(
            buffer[(x, row)].modifier.contains(Modifier::BOLD),
            "方式标签应使用粗体：{line}"
        );
        assert!(
            !buffer[(x, row)].modifier.contains(Modifier::REVERSED),
            "方式标签不应使用反色：{line}"
        );
    }
    assert_eq!(
        buffer[(info_x, row)].fg,
        app.theme.accent,
        "INFO 级别应使用强调色：{line}"
    );
    assert_eq!(
        buffer[(chain_x, row)].fg,
        app.theme.upload,
        "PROXY 方式应使用与 Web 一致的紫色：{line}"
    );
    assert_eq!(
        buffer[(time_x, row)].fg,
        app.theme.muted,
        "时间戳应使用与 Web 一致的次要前景色：{line}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn styles_log_levels_like_web_without_background() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-log-levels-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    let mk = |level: &str, msg: &str| LogEntry {
        timestamp: "2026-01-01T01:33:41+08:00".to_string(),
        level: level.to_string(),
        message: msg.to_string(),
        chain: Some("DIRECT".to_string()),
        epoch: 0,
    };
    app.logs.push_back(mk("info", "info-line"));
    app.logs.push_back(mk("warn", "warn-line"));
    app.logs.push_back(mk("error", "error-line"));
    app.logs.push_back(mk("debug", "debug-line"));
    app.view = View::Overview;
    let terminal = render(&mut app);
    let expected = [
        ("info-line", "[INFO]", app.theme.accent),
        ("warn-line", "[WARN]", app.theme.warn),
        ("error-line", "[ERROR]", app.theme.danger),
        ("debug-line", "[DEBUG]", app.theme.muted),
    ];
    let buffer = terminal.backend().buffer();
    for (needle, tag, color) in expected {
        let row = (0..buffer.area.height)
            .find(|y| row_text(&terminal, *y).contains(needle))
            .expect("找到日志行");
        let line = row_text(&terminal, row);
        let start = line
            .find(tag)
            .unwrap_or_else(|| panic!("级别标签应为 {tag}：{line}")) as u16;
        for x in start..start + tag.len() as u16 {
            assert_eq!(
                buffer[(x, row)].bg,
                Color::Reset,
                "级别标签不应带背景色：{line}"
            );
            assert_eq!(
                buffer[(x, row)].fg,
                color,
                "级别标签颜色应与 Web 一致：{line}"
            );
            assert!(
                buffer[(x, row)].modifier.contains(Modifier::BOLD),
                "级别标签应使用粗体：{line}"
            );
            assert!(
                !buffer[(x, row)].modifier.contains(Modifier::REVERSED),
                "级别标签不应使用反色：{line}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn renders_connections_columns_and_process_width() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-conns-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    app.conns = Connections {
        connections: vec![ConnectionRow {
            id: "1".to_string(),
            network: "tcp".to_string(),
            host: "example.com".to_string(),
            port: "443".to_string(),
            process: "microsoft-edge-helper-renderer-x64".to_string(),
            chains: vec!["DIRECT".to_string()],
            raw_chains: Vec::new(),
            rule: Some("DOMAIN-SUFFIX,example.com,DIRECT".to_string()),
            upload: 1000,
            download: 2000,
            start: "2026-12-19T02:07:42".to_string(),
            active: true,
        }],
        upload_total: 1000,
        download_total: 2000,
        bytes_known: true,
        connection_history: false,
    };
    app.status.proxy_mode = ProxyMode::Rule;
    app.view = View::Connections;
    let terminal = render_sized(&mut app, 200, 32);
    let text = buffer_text(&terminal);
    let compact_text = compact(&text);
    assert!(
        compact_text.contains("命中规则代理节点下载上传开始时间"),
        "列顺序应为命中规则在代理节点之前、下载在上传之前\n{text}"
    );
    assert!(
        compact_text.contains("DOMAIN-SUFFIX,example.com,DIRECT"),
        "规则模式应显示命中规则\n{text}"
    );
    assert!(
        compact_text.contains("直连2.0KB1000B"),
        "代理节点列应显示直连，下载列显示下载流量、上传列显示上传流量\n{text}"
    );
    assert!(
        compact_text.contains("microsoft-edge-helper"),
        "进程列应按实际列宽截断，宽终端下不应固定截到 18 字符\n{text}"
    );
    {
        let list_buffer = terminal.backend().buffer();
        for (needle, first) in [("目标地址", "目"), ("example.com", "e")] {
            let y = (0..32u16)
                .find(|y| compact(&row_text(&terminal, *y)).contains(needle))
                .unwrap_or_else(|| panic!("未找到 {needle} 行"));
            let borders: Vec<u16> = (28..199u16)
                .filter(|x| list_buffer[(*x, y)].symbol() == "│")
                .collect();
            let left = borders
                .iter()
                .copied()
                .find(|x| list_buffer[(*x + 1, y)].symbol() != "│")
                .expect("未找到连接列表左边框");
            let right = borders
                .iter()
                .rev()
                .copied()
                .find(|x| list_buffer[(*x - 1, y)].symbol() != "│")
                .expect("未找到连接列表右边框");
            assert_eq!(
                list_buffer[(left + 1, y)].symbol(),
                " ",
                "{needle} 行左侧应留 1 个空格"
            );
            assert_eq!(
                list_buffer[(left + 2, y)].symbol(),
                first,
                "{needle} 行内容应从左侧 1 个空格之后开始"
            );
            assert_eq!(
                list_buffer[(right - 1, y)].symbol(),
                " ",
                "{needle} 行右侧应留 1 个空格"
            );
        }
    }
    let (_, info_y) = locate(&terminal, "活动连接").expect("未找到活动连接信息格");
    let buffer = terminal.backend().buffer();
    let top = (0..buffer.area.width)
        .filter(|x| buffer[(*x, info_y - 1)].symbol() == "┌")
        .count();
    let bottom = (0..buffer.area.width)
        .filter(|x| buffer[(*x, info_y + 1)].symbol() == "└")
        .count();
    assert_eq!(
        (top, bottom),
        (3, 3),
        "统计行应为一颗三列信息格（与运行总览核心信息格同款）\n{text}"
    );
    assert!(
        compact_text.contains("活动连接1"),
        "统计格应显示活动连接数\n{text}"
    );
    app.status.proxy_mode = ProxyMode::Global;
    let global_terminal = render_sized(&mut app, 200, 32);
    assert!(
        compact(&buffer_text(&global_terminal)).contains("全局代理"),
        "全局代理模式应显示全局代理\n{}",
        buffer_text(&global_terminal)
    );
    app.status.proxy_mode = ProxyMode::Rule;
    app.conns.connections[0].rule = None;
    let missing_terminal = render_sized(&mut app, 200, 32);
    assert!(
        compact(&buffer_text(&missing_terminal)).contains("--"),
        "规则模式未命中时应显示 --\n{}",
        buffer_text(&missing_terminal)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn renders_overview_alive_metric_colors() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-metric-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    app.nodes = vec![
        node("快节点", Some(80)),
        node("慢节点", Some(320)),
        node("未测速", None),
    ];
    app.view = View::Overview;
    let terminal = render(&mut app);
    let (label_x, y) = locate(&terminal, "可用节点").expect("未找到可用节点指标");
    let buffer = terminal.backend().buffer();
    let right_border = (label_x..buffer.area.width)
        .find(|x| buffer[(*x, y)].symbol() == "│")
        .expect("未找到指标格右边框");
    let total_x = right_border - 2;
    let alive_x = total_x - 4;
    assert_eq!(buffer[(alive_x, y)].symbol(), "2");
    assert_eq!(buffer[(total_x, y)].symbol(), "3");
    assert_eq!(buffer[(alive_x, y)].fg, app.theme.success, "可用数应为绿色");
    assert_eq!(
        buffer[(total_x, y)].fg,
        app.theme.fg,
        "总数应保持默认前景色"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn themes_use_transparent_surfaces() {
    let dark = Theme::dark();
    assert_eq!(dark.kind, ThemeKind::Dark);
    assert_eq!(dark.ink, Color::Rgb(0, 0, 0), "暗色反色文字色应为纯黑");
    assert_eq!(dark.surface, Color::Reset, "暗色面板底色应透明");
    assert_eq!(Theme::light().surface, Color::Reset, "亮色面板底色应透明");
    let Color::Rgb(r, g, b) = dark.highlight_bg else {
        panic!("选中背景应为混合后的 RGB 常量");
    };
    assert!(
        u32::from(r) + u32::from(g) + u32::from(b) < 90,
        "暗色选中背景应为向纯黑混合后的深色：{:?}",
        dark.highlight_bg
    );
    let light = Theme::light();
    let Color::Rgb(r, g, b) = light.highlight_bg else {
        panic!("选中背景应为混合后的 RGB 常量");
    };
    assert!(
        u32::from(r) + u32::from(g) + u32::from(b) > 700,
        "亮色选中背景应为向浅色混合后的淡色：{:?}",
        light.highlight_bg
    );
    assert_ne!(dark.highlight_bg, dark.ink, "选中背景应与反色文字色区分");
    assert_ne!(dark.highlight_bg, dark.accent, "选中背景不应直接使用强调色");
    assert_ne!(dark.overlay, dark.ink, "暗色弹窗底色应与反色文字色区分");
    assert_ne!(light.overlay, light.ink, "亮色弹窗底色应与反色文字色区分");
}

#[test]
fn toast_shows_full_wide_message() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-toast-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);

    let message = "核心已停止，系统代理已还原为原设置";
    app.push_toast(ToastLevel::Success, message.to_string());
    let terminal = render_sized(&mut app, 100, 32);
    let text = buffer_text(&terminal);
    assert!(
        compact(&text).contains(&compact(message)),
        "中文提示条被裁切：{text}"
    );
    let buffer = terminal.backend().buffer();
    let toast_right = (0..100u16)
        .filter(|x| buffer[(*x, 30u16)].bg == app.theme.overlay)
        .max()
        .expect("未找到提示条背景");
    assert_eq!(toast_right, 97, "提示条右边缘应与右边框留一格间距");
    assert_eq!(buffer[(98, 30u16)].symbol(), " ");
    assert_eq!(buffer[(99, 30u16)].symbol(), "│");
    let long = "这是一条用于验证提示条按显示宽度而不是字符数进行截断的长中文提示消息内容补充文字";
    app.push_toast(ToastLevel::Error, long.to_string());
    let terminal = render_sized(&mut app, 72, 22);
    let compact_text = compact(&buffer_text(&terminal));
    assert!(
        compact_text.contains('…'),
        "超宽提示应按显示宽度截断并补省略号"
    );
    assert!(
        !compact_text.contains(&compact(long)),
        "超宽提示不应整条塞入窄终端"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn subscription_list_card_layout_and_inline_edit() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-sub-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let parsed = parse_subscription("trojan://pass@tr.example.com:443#NodeA").expect("解析订阅");
    {
        let mut guard = store.lock().expect("锁定设置");
        guard
            .set_subscription("https://b.bbydy.org/sub?token=secret", &parsed)
            .expect("保存订阅");
        guard
            .add_subscription("https://backup.example.org/clash")
            .expect("添加备用订阅");
    }
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    app.view = View::Subscription;
    app.subscription_focus = SubscriptionField::Subscription;

    let terminal = render_sized(&mut app, 100, 32);
    let compact_text = compact(&buffer_text(&terminal));
    for expected in [
        "订阅列表",
        "当前订阅：https://b.bbydy.org",
        "订阅地址",
        "更新时间",
        "●https://b.bbydy.org/sub?token=secret",
        "○https://backup.example.org/clash",
    ] {
        assert!(
            compact_text.contains(expected),
            "订阅列表缺少：{expected}\n{compact_text}"
        );
    }
    assert!(
        !compact_text.contains("地址："),
        "不应再显示旧的「地址：」标签：{compact_text}"
    );
    assert!(
        !compact_text.contains("更新时间："),
        "第一行右侧与表头不再使用「更新时间：」标签：{compact_text}"
    );
    let (current_x, current_y) = locate(&terminal, "当前订阅：").expect("未找到当前订阅行");
    let current_row = row_text(&terminal, current_y);
    assert!(
        !current_row.contains("更新时间") && !current_row.contains("2026-"),
        "当前订阅行右侧不应再显示更新时间：{current_row}"
    );
    let (header_x, header_y) = locate(&terminal, "订阅地址").expect("未找到订阅地址表头");
    assert_eq!(
        header_x, current_x,
        "订阅地址起始位置应与当前订阅左对齐"
    );
    let (time_x, time_y) = locate(&terminal, "更新时间").expect("未找到更新时间表头");
    assert_eq!(time_y, header_y, "表头应同处一行");
    assert!(time_x > 50, "更新时间列应靠右显示，实际 x={time_x}");
    let row_y = (0..32u16)
        .find(|y| compact(&row_text(&terminal, *y)).contains("token=secret"))
        .expect("未找到订阅地址行");
    let (marker_x, marker_y) = locate(&terminal, "●").expect("未找到当前订阅标记");
    assert_eq!(marker_y, row_y, "当前订阅标记应位于订阅地址行内");
    assert_eq!(
        marker_x, header_x,
        "当前订阅标记应位于订阅地址列内容最前方"
    );
    let backup_y = (0..32u16)
        .find(|y| compact(&row_text(&terminal, *y)).contains("backup.example.org"))
        .expect("未找到非当前订阅行");
    let (inactive_x, inactive_y) = locate(&terminal, "○").expect("未找到非当前订阅标记");
    assert_eq!(
        inactive_y, backup_y,
        "非当前订阅标记应位于对应订阅地址行内"
    );
    assert_eq!(
        inactive_x, header_x,
        "非当前订阅标记应位于订阅地址列内容最前方"
    );
    let row = row_text(&terminal, row_y);
    let date: String = row
        .split_whitespace()
        .find(|part| part.len() == 10 && part.chars().filter(|ch| *ch == '-').count() == 2)
        .unwrap_or_default()
        .to_string();
    let time: String = row
        .split_whitespace()
        .find(|part| part.len() == 5 && part.contains(':'))
        .unwrap_or_default()
        .to_string();
    assert!(
        !date.is_empty() && time.len() == 5,
        "订阅行应显示 yyyy-MM-dd HH:mm 更新时间：{row}"
    );

    app.subscription_editing = true;
    app.subscription_edit_index = Some(0);
    app.subscription_input = "https://b.bbydy.org/sub?token=secret".to_string();
    let terminal = render_sized(&mut app, 100, 32);
    let compact_text = compact(&buffer_text(&terminal));
    assert!(
        compact_text.contains("token=secret"),
        "编辑态应在列表行内联显示输入内容"
    );
    assert!(
        !compact_text.contains('▏'),
        "原生光标模式下不应再绘制字符光标"
    );
    assert!(
        compact_text.contains("当前订阅："),
        "编辑态仍应保留「当前订阅」标签"
    );
    for removed in ["Enter编辑订阅地址", "Enter导入并保存"] {
        assert!(
            !compact_text.contains(removed),
            "订阅列表内不应再显示提示行：{removed}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn subscription_rule_test_block_and_focus_marker() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-rule-test-ui-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let mut app = rules_editor_app(&dir);
    app.view = View::Subscription;
    app.rules_text = "DOMAIN-SUFFIX,example.com,DIRECT\nMATCH,PROXY".to_string();
    app.rule_test_target = "api.example.com".to_string();
    app.rule_test_result = Some("DOMAIN-SUFFIX,example.com,DIRECT".to_string());
    app.rule_test_mode = Some("PROXY".to_string());
    app.rule_test_chain = vec!["日本02".to_string(), "PROXY".to_string()];
    app.subscription_focus = SubscriptionField::RuleTest;

    let terminal = render_sized(&mut app, 120, 32);
    let compact_text = compact(&buffer_text(&terminal));
    for expected in [
        "规则列表",
        "分流测试",
        "›测试地址：api.example.com",
        "出口模式：PROXY",
        "命中规则：DOMAIN-SUFFIX,example.com,DIRECT",
        "代理链路：日本02→PROXY",
    ] {
        assert!(
            compact_text.contains(expected),
            "分流测试区域缺少：{expected}\n{compact_text}"
        );
    }
    let (test_x, test_y) = locate(&terminal, "测试地址：").expect("未找到测试地址标签");
    let (mode_x, mode_y) = locate(&terminal, "出口模式：").expect("未找到出口模式标签");
    let (rule_x, rule_y) = locate(&terminal, "命中规则：").expect("未找到命中规则标签");
    let (chain_x, chain_y) = locate(&terminal, "代理链路：").expect("未找到代理链路标签");
    assert_eq!(test_y, mode_y, "测试地址与出口模式应在同一行");
    assert_eq!(rule_y, chain_y, "命中规则与代理链路应在同一行");
    assert_eq!(test_x, rule_x, "左列上下标签起始列应一致");
    assert_eq!(mode_x, chain_x, "右列上下标签起始列应一致");
    assert!(mode_x > test_x + 10, "左右两列应分为两列网格");
    let buffer = terminal.backend().buffer();
    assert_eq!(
        buffer[(test_x - 1, test_y)].symbol(),
        "›",
        "选中行左侧应显示焦点标记"
    );
    assert_eq!(
        buffer[(test_x - 1, test_y)].fg,
        app.theme.accent,
        "焦点标记应为强调色"
    );
    assert_eq!(
        buffer[(test_x - 2, test_y)].symbol(),
        "│",
        "焦点标记应紧邻左边框内侧"
    );
    assert_eq!(
        buffer[(test_x, test_y)].fg,
        app.theme.accent,
        "选中标签应为强调色"
    );
    assert!(
        buffer[(test_x, test_y)]
            .modifier
            .contains(Modifier::BOLD),
        "选中标签应为粗体"
    );
    assert_eq!(
        buffer[(rule_x, rule_y)].fg,
        app.theme.muted,
        "未选中标签应为次要前景色"
    );
    assert_eq!(
        buffer[(test_x, test_y)].bg,
        app.theme.surface,
        "选中行不应使用整行背景高亮"
    );
    assert_eq!(
        buffer[(mode_x, test_y)].bg,
        app.theme.surface,
        "选中行右列不应使用整行背景高亮"
    );

    let commands = app.handle_key(KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE));
    match commands.as_slice() {
        [AppCommand::TestRules { target, rules }] => {
            assert_eq!(target.as_str(), "api.example.com");
            assert_eq!(
                rules,
                &vec![
                    "DOMAIN-SUFFIX,example.com,DIRECT".to_string(),
                    "MATCH,PROXY".to_string()
                ]
            );
        }
        other => panic!("t 应提交分流测试命令：{other:?}"),
    }
    assert!(app.rule_test_pending);
    app.subscription_focus = SubscriptionField::Rules;
    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(!app.rules_editing, "分流测试进行中应禁止编辑规则");
    app.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE));
    assert!(app.confirm.is_none(), "分流测试进行中应禁止重置规则");
    app.subscription_focus = SubscriptionField::RuleTest;
    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(!app.rule_test_editing, "分流测试进行中应禁止修改测试地址");
    app.view = View::Core;
    app.core_focus = CoreField::Kind;
    let commands = app.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
    assert!(commands.is_empty(), "分流测试进行中应禁止切换核心类型");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn subscription_rules_block_pads_both_sides() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-rules-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    app.view = View::Subscription;
    app.rules_text = "DOMAIN-SUFFIX,example.com,DIRECT\nIP-CIDR,10.0.0.0/8,REJECT".to_string();
    let terminal = render_sized(&mut app, 120, 32);
    let buffer = terminal.backend().buffer();
    let y = (0..32u16)
        .find(|y| compact(&row_text(&terminal, *y)).contains("DOMAIN-SUFFIX"))
        .expect("未找到分流规则内容行");
    let borders: Vec<u16> = (28..120u16)
        .filter(|x| buffer[(*x, y)].symbol() == "│")
        .collect();
    let left = borders
        .iter()
        .copied()
        .find(|x| buffer[(*x + 1, y)].symbol() != "│")
        .expect("未找到分流规则左边框");
    let right = borders
        .iter()
        .rev()
        .copied()
        .find(|x| buffer[(*x - 1, y)].symbol() != "│")
        .expect("未找到分流规则右边框");
    assert_eq!(
        buffer[(left + 1, y)].symbol(),
        " ",
        "分流规则内容行左侧应留 1 个空格"
    );
    assert_eq!(
        buffer[(left + 2, y)].symbol(),
        "D",
        "分流规则内容应从左侧 1 个空格之后开始"
    );
    assert_eq!(
        buffer[(right - 1, y)].symbol(),
        " ",
        "分流规则内容行右侧应留 1 个空格"
    );
    let hint_y = (y + 1..32u16)
        .find(|y| compact(&row_text(&terminal, *y)).contains("分流规则仅在规则模式下生效"))
        .expect("未找到分流规则提示行");
    assert_eq!(
        buffer[(left + 1, hint_y)].symbol(),
        " ",
        "分流规则提示行左侧也应留 1 个空格"
    );
    assert_eq!(
        buffer[(left + 2, hint_y)].symbol(),
        "分",
        "分流规则提示行从左侧 1 个空格之后开始"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn rules_editor_app(dir: &std::path::Path) -> App {
    let store = Arc::new(Mutex::new(Store::load(None, Some(dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    App::new(core, store)
}

#[test]
fn rules_editor_moves_cursor_with_arrow_keys() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-rules-cursor-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let mut app = rules_editor_app(&dir);
    app.view = View::Subscription;
    app.subscription_focus = SubscriptionField::Rules;
    app.sync_texts();
    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(app.rules_editing, "在规则区域按 Enter 应进入编辑");
    assert_eq!(
        app.rules_cursor,
        editor::char_len(&app.rules_text),
        "进入编辑时光标应停在文末"
    );

    let before = app.rules_cursor;
    app.handle_key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
    let (line, _col) = editor::cursor_line_col(&app.rules_text, app.rules_cursor);
    assert!(app.rules_cursor < before, "上方向键应把光标移到上一行");
    assert_eq!(line, editor::split_lines(&app.rules_text).len() - 2);

    app.handle_key(KeyEvent::new(KeyCode::Home, KeyModifiers::NONE));
    let (_, col) = editor::cursor_line_col(&app.rules_text, app.rules_cursor);
    assert_eq!(col, 0, "Home 应把光标移到行首");

    app.handle_key(KeyEvent::new(KeyCode::End, KeyModifiers::NONE));
    let (_, end_col) = editor::cursor_line_col(&app.rules_text, app.rules_cursor);
    assert!(end_col > 0, "End 应把光标移到行尾");

    app.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
    let (_, left_col) = editor::cursor_line_col(&app.rules_text, app.rules_cursor);
    assert_eq!(left_col, end_col - 1, "左方向键应把光标左移一个字符");

    app.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
    let (_, right_col) = editor::cursor_line_col(&app.rules_text, app.rules_cursor);
    assert_eq!(right_col, end_col, "右方向键应把光标右移一个字符");

    for _ in 0..40 {
        app.handle_key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
    }
    let (line, _) = editor::cursor_line_col(&app.rules_text, app.rules_cursor);
    assert_eq!(line, 0, "连续上移应停在第一行");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rules_editor_deletes_default_rule_line() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-rules-delete-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let mut app = rules_editor_app(&dir);
    app.view = View::Subscription;
    app.subscription_focus = SubscriptionField::Rules;
    app.sync_texts();
    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    let before = editor::split_lines(&app.rules_text)
        .iter()
        .map(|line| line.to_string())
        .collect::<Vec<String>>();
    let first = before.first().cloned().unwrap_or_default();
    assert!(!first.is_empty(), "默认规则应非空");

    app.handle_key(KeyEvent::new(KeyCode::Home, KeyModifiers::NONE));
    for _ in 0..40 {
        app.handle_key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
    }
    app.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL));
    let after = editor::split_lines(&app.rules_text)
        .iter()
        .map(|line| line.to_string())
        .collect::<Vec<String>>();
    assert_eq!(after.len(), before.len() - 1, "Ctrl+D 应删除光标所在整行");
    assert!(!after.contains(&first), "默认维护的规则行应可被删除");

    let commands = app.handle_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL));
    match commands.as_slice() {
        [AppCommand::SaveRules(rules)] => {
            assert_eq!(rules.len(), before.len() - 1, "保存时应提交删减后的规则");
            let mut store = vpn_cc::store::lock_store(&app.store);
            let saved = store.set_rules(rules).expect("保存规则到存储");
            assert_eq!(saved.len(), before.len() - 1);
            assert!(!saved.contains(&first), "删除后的默认规则不应再被持久化");
        }
        other => panic!("保存应返回 SaveRules 命令：{other:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rules_editor_cancel_restores_saved_rules() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-rules-cancel-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let mut app = rules_editor_app(&dir);
    app.view = View::Subscription;
    app.subscription_focus = SubscriptionField::Rules;
    app.sync_texts();
    let saved = app.rules_text.clone();
    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    for _ in 0..40 {
        app.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL));
    }
    assert_eq!(app.rules_text, "", "连续 Ctrl+D 应清空全部规则行");
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(!app.rules_editing, "Esc 应退出编辑");
    assert_eq!(app.rules_text, saved, "Esc 应还原为已保存规则");
    assert_eq!(
        app.rules_cursor,
        editor::char_len(&saved),
        "取消后光标应回到文末"
    );
    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(app.rules_text, saved, "重新进入编辑应加载已保存规则");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rules_editor_scrolls_to_keep_cursor_visible() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-rules-scroll-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let mut app = rules_editor_app(&dir);
    app.view = View::Subscription;
    app.subscription_focus = SubscriptionField::Rules;
    let rules: Vec<String> = (0..30)
        .map(|index| format!("DOMAIN,rule{index}.example.com,DIRECT"))
        .collect();
    app.rules_text = rules.join("\n");
    app.rules_editing = true;
    app.rules_cursor = editor::char_len(&app.rules_text);

    let terminal = render_sized(&mut app, 100, 24);
    let bottom = compact(&buffer_text(&terminal));
    assert!(
        bottom.contains("rule29.example.com"),
        "光标所在末行应位于视口内：{bottom}"
    );
    assert!(
        !bottom.contains("rule0.example.com"),
        "超出视口的首行不应显示"
    );

    for _ in 0..40 {
        app.handle_key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
    }
    let terminal = render_sized(&mut app, 100, 24);
    let top = compact(&buffer_text(&terminal));
    assert!(
        top.contains("rule0.example.com"),
        "光标回到首行后视口应跟随到顶部：{top}"
    );
    assert!(
        !top.contains("rule29.example.com"),
        "视口应随光标上移收起末行"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rules_editor_edits_at_cursor_and_merges_lines() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-rules-merge-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let mut app = rules_editor_app(&dir);
    app.rules_editing = true;
    app.rules_text = "AAA\nBBB".to_string();
    app.rules_cursor = 0;

    app.handle_key(KeyEvent::new(KeyCode::Char('X'), KeyModifiers::NONE));
    assert_eq!(app.rules_text, "XAAA\nBBB", "字符应插入到光标处而不是文末");

    app.handle_key(KeyEvent::new(KeyCode::Delete, KeyModifiers::NONE));
    assert_eq!(app.rules_text, "XAA\nBBB", "Delete 应删除光标处字符");

    app.rules_cursor = 1;
    app.handle_key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
    assert_eq!(app.rules_text, "AA\nBBB", "Backspace 应删除光标前字符");

    app.rules_cursor = 3;
    app.handle_key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
    assert_eq!(app.rules_text, "AABBB", "Backspace 跨行应合并两行");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rules_editor_renders_cursor_at_cursor_position() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-rules-render-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let mut app = rules_editor_app(&dir);
    app.view = View::Subscription;
    app.subscription_focus = SubscriptionField::Rules;
    app.rules_editing = true;
    app.rules_text = "GEOSITE,cn,DIRECT\nMATCH,PROXY".to_string();
    app.rules_cursor = 7;

    let terminal = render_sized(&mut app, 120, 32);
    let y = (0..32u16)
        .find(|y| compact(&row_text(&terminal, *y)).contains("GEOSITE"))
        .expect("未找到分流规则首行");
    assert!(
        !row_text(&terminal, y).contains('▏'),
        "原生光标模式不应绘制字符光标"
    );
    let (line_x, line_y) = locate(&terminal, "GEOSITE").expect("未找到规则行起点");
    assert_eq!(line_y, y);
    let mut terminal = terminal;
    let cursor = terminal
        .backend_mut()
        .get_cursor_position()
        .expect("读取光标位置");
    assert_eq!(
        (cursor.x, cursor.y),
        (line_x + 7, line_y),
        "原生光标应停在光标索引对应的列上"
    );

    app.cursor_glyph_fallback = true;
    let terminal = render_sized(&mut app, 120, 32);
    let y = (0..32u16)
        .find(|y| compact(&row_text(&terminal, *y)).contains("GEOSITE"))
        .expect("未找到分流规则首行");
    assert!(
        compact(&row_text(&terminal, y)).contains("GEOSITE▏"),
        "回退模式字符光标应渲染在光标所在位置：{}",
        row_text(&terminal, y)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rules_editor_keeps_editing_when_rules_invalid() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-rules-invalid-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let mut app = rules_editor_app(&dir);
    app.view = View::Subscription;
    app.subscription_focus = SubscriptionField::Rules;
    app.sync_texts();
    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));

    // 删空全部规则后保存：应留在编辑态并提示原因
    for _ in 0..40 {
        app.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL));
    }
    assert_eq!(app.rules_text, "");
    let commands = app.handle_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL));
    assert!(commands.is_empty(), "非法规则不应提交保存命令");
    assert!(app.rules_editing, "保存校验失败应保持在编辑态");
    assert_eq!(app.rules_text, "", "校验失败不应改写编辑内容");
    assert!(
        app.toast
            .as_ref()
            .is_some_and(|toast| toast.level == ToastLevel::Error),
        "应弹出错误提示"
    );

    // MATCH 不在末尾：同样留在编辑态并提示
    app.toast = None;
    app.rules_text = "MATCH,PROXY\nDOMAIN-SUFFIX,example.com,DIRECT".to_string();
    app.rules_cursor = editor::char_len(&app.rules_text);
    let commands = app.handle_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL));
    assert!(commands.is_empty(), "MATCH 不在末尾不应提交保存");
    assert!(app.rules_editing, "校验失败应保持在编辑态");
    assert!(
        app.toast
            .as_ref()
            .is_some_and(|toast| toast.message.contains("MATCH")),
        "应提示 MATCH 位置错误：{:?}",
        app.toast.as_ref().map(|toast| toast.message.clone())
    );

    // 修正后再次保存：应提交并退出编辑
    app.toast = None;
    app.rules_text = "DOMAIN-SUFFIX,example.com,DIRECT\nMATCH,PROXY".to_string();
    app.rules_cursor = editor::char_len(&app.rules_text);
    let commands = app.handle_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL));
    assert!(
        matches!(commands.as_slice(), [AppCommand::SaveRules(rules)] if rules.len() == 2),
        "修正后应提交保存命令：{commands:?}"
    );
    assert!(
        app.rules_editing,
        "保存结果返回前应保持编辑态，失败时保留编辑内容"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rules_editor_ctrl_home_end_jump_to_text_bounds() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-rules-jump-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let mut app = rules_editor_app(&dir);
    app.view = View::Subscription;
    app.subscription_focus = SubscriptionField::Rules;
    app.sync_texts();
    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    let total = editor::char_len(&app.rules_text);
    assert_eq!(app.rules_cursor, total);

    app.handle_key(KeyEvent::new(KeyCode::Home, KeyModifiers::CONTROL));
    assert_eq!(app.rules_cursor, 0, "Ctrl+Home 应跳到文本开头");
    let (line, col) = editor::cursor_line_col(&app.rules_text, app.rules_cursor);
    assert_eq!((line, col), (0, 0));

    app.handle_key(KeyEvent::new(KeyCode::End, KeyModifiers::CONTROL));
    assert_eq!(app.rules_cursor, total, "Ctrl+End 应跳到文本末尾");
    let lines = editor::split_lines(&app.rules_text);
    let (line, col) = editor::cursor_line_col(&app.rules_text, app.rules_cursor);
    assert_eq!(line, lines.len() - 1);
    assert_eq!(col, lines[line].chars().count());

    // 提示行应包含首末行键位；窄终端应回退到紧凑提示且不被截断
    let terminal = render_sized(&mut app, 120, 32);
    assert!(
        compact(&buffer_text(&terminal)).contains("Ctrl+Home/End首末行"),
        "编辑提示应包含 Ctrl+Home/End 首末行"
    );
    let terminal = render_sized(&mut app, 100, 32);
    let hint = compact(&buffer_text(&terminal));
    assert!(
        hint.contains("Ctrl+Home/End首末行") && hint.contains("Esc退出"),
        "100 列下紧凑提示应完整显示：{hint}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cursor_fallback_mode_draws_line_glyph() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-cursor-fallback-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let mut app = rules_editor_app(&dir);
    app.cursor_glyph_fallback = true;
    app.view = View::Subscription;
    app.subscription_focus = SubscriptionField::Subscription;
    app.subscription_editing = true;
    app.subscription_input = "https://b.bbydy.org/sub?token=secret".to_string();
    let terminal = render_sized(&mut app, 100, 32);
    let compact_text = compact(&buffer_text(&terminal));
    assert!(
        compact_text.contains("token=secret▏"),
        "回退模式地址输入应绘制字符光标：{compact_text}"
    );

    app.subscription_editing = false;
    app.subscription_focus = SubscriptionField::Probe;
    app.health_check_editing = true;
    app.health_check_input = "https://example.com/health".to_string();
    let terminal = render_sized(&mut app, 100, 32);
    let compact_text = compact(&buffer_text(&terminal));
    assert!(
        compact_text.contains("health▏"),
        "回退模式探测地址输入应绘制字符光标：{compact_text}"
    );
    app.health_check_editing = false;

    app.subscription_focus = SubscriptionField::Rules;
    app.rules_editing = true;
    app.rules_text = "GEOSITE,cn,DIRECT\nMATCH,PROXY".to_string();
    app.rules_cursor = 7;
    let terminal = render_sized(&mut app, 120, 32);
    let y = (0..32u16)
        .find(|y| compact(&row_text(&terminal, *y)).contains("GEOSITE"))
        .expect("未找到分流规则首行");
    assert!(
        compact(&row_text(&terminal, y)).contains("GEOSITE▏"),
        "回退模式规则编辑器应绘制字符光标：{}",
        row_text(&terminal, y)
    );

    app.rules_editing = false;
    app.view = View::Core;
    app.core_focus = vpn_cc::app::CoreField::Port;
    app.port_editing = true;
    app.port_input = "8080".to_string();
    let terminal = render_sized(&mut app, 120, 32);
    let compact_text = compact(&buffer_text(&terminal));
    assert!(
        compact_text.contains("8080▏"),
        "回退模式端口编辑应绘制字符光标：{compact_text}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn app_reloads_settings_changed_by_other_process() {
    let _layout = lock_core_layout();
    let dir = std::env::temp_dir().join(format!("vpn-cc-reload-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    app.view = View::Subscription;
    app.sync_texts();
    let initial = app.rules_text.clone();

    std::thread::sleep(std::time::Duration::from_millis(30));
    {
        let mut external = Store::load(None, Some(&dir)).expect("外部进程加载设置");
        external
            .set_rules(&["DOMAIN,external.example,DIRECT".to_string()])
            .expect("外部进程保存规则");
    }
    assert_eq!(app.rules_text, initial, "轮询前不应直接变化");
    assert!(app.poll_store_changes(), "检测到设置文件变化应重载");
    assert_eq!(
        app.rules_text, "DOMAIN,external.example,DIRECT\nMATCH,PROXY",
        "重载后应同步新的规则文本"
    );
    assert!(!app.poll_store_changes(), "没有新变化时不应重复重载");

    std::thread::sleep(std::time::Duration::from_millis(30));
    app.rules_editing = true;
    app.rules_text = "DOMAIN,editing.local,DIRECT".to_string();
    {
        let mut external = Store::load(None, Some(&dir)).expect("外部进程加载设置");
        external
            .set_rules(&["DOMAIN,external2.example,DIRECT".to_string()])
            .expect("外部进程再次保存规则");
    }
    assert!(app.poll_store_changes(), "编辑中仍应载入外部设置");
    assert_eq!(
        app.rules_text, "DOMAIN,editing.local,DIRECT",
        "编辑中的规则文本不应被外部修改覆盖"
    );
    let stored = {
        let store = vpn_cc::store::lock_store(&app.store);
        store.settings().rules.clone()
    };
    assert_eq!(
        stored,
        vec![
            "DOMAIN,external2.example,DIRECT".to_string(),
            "MATCH,PROXY".to_string()
        ],
        "取消编辑应还原到最新的外部规则"
    );

    app.core_version = "old".to_string();
    app.core_version_pending = false;
    std::thread::sleep(std::time::Duration::from_millis(30));
    {
        let mut external = Store::load(None, Some(&dir)).expect("外部进程加载设置");
        external
            .set_core_kind(vpn_cc::core::CoreKind::Xray)
            .expect("外部进程保存核心类型");
    }
    assert!(app.poll_store_changes(), "核心类型变化应触发重载");
    assert!(
        app.core_version_pending,
        "外部切换核心类型后应重新探测核心版本"
    );
    assert!(
        app.core_version.is_empty(),
        "外部切换核心类型后应清理旧核心版本：{}",
        app.core_version
    );

    std::thread::sleep(std::time::Duration::from_millis(30));
    std::fs::write(dir.join("settings.json"), "{invalid").expect("写入损坏设置");
    assert!(!app.poll_store_changes(), "损坏设置不应视为重载成功");
    let message = app
        .toast
        .as_ref()
        .map(|toast| toast.message.clone())
        .unwrap_or_default();
    assert!(
        message.contains("设置自动重载失败"),
        "外部设置损坏时应给出重载失败提示：{message}"
    );
    app.tick();
    app.tick();
    let remaining = app.toast.as_ref().map(|toast| toast.remaining).unwrap_or(0);
    assert!(
        !app.poll_store_changes(),
        "损坏设置未变化时不应重复触发重载"
    );
    assert_eq!(
        app.toast.as_ref().map(|toast| toast.remaining).unwrap_or(0),
        remaining,
        "损坏设置未变化时不应重复推送错误提示"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn own_settings_save_does_not_trigger_store_reload() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-own-save-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    app.execute(AppCommand::SetRefreshMinutes(60))
        .expect("保存延迟检测周期");
    app.execute(AppCommand::SetSubscriptionRefreshHours(12))
        .expect("保存订阅更新周期");
    assert!(
        !app.poll_store_changes(),
        "TUI 自身保存设置后不应再次触发自动重载"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn switching_core_kind_clears_version_and_update_state() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-core-kind-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    app.core_version = "old".to_string();
    app.core_version_pending = false;
    app.update_state.insert(
        vpn_cc::app::InstallTarget::Geo,
        vpn_cc::app::UpdateState::NoVersion,
    );
    app.execute(AppCommand::SetCoreKind(vpn_cc::core::CoreKind::Xray))
        .expect("切换核心类型");
    assert!(
        app.core_version.is_empty(),
        "内部切换核心类型后应清除旧版本"
    );
    assert!(app.core_version_pending, "内部切换核心类型后应重新探测版本");
    assert!(
        app.update_state.is_empty(),
        "内部切换核心类型后应清空更新状态"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn external_core_file_change_refreshes_runtime_state() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-core-stamp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let core_file = dir.join("mihomo");
    write_core_file(&core_file, b"v1");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: Some(core_file.clone()),
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    app.core_version = "old".to_string();
    app.core_version_pending = false;
    write_core_file(&core_file, b"v2-updated");
    assert!(app.poll_store_changes(), "核心文件变化应触发运行时状态刷新");
    assert!(app.core_version.is_empty());
    assert!(app.core_version_pending);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn subscription_mode_block_lists_options_vertically() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-mode-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    app.view = View::Subscription;
    let terminal = render_sized(&mut app, 100, 32);
    let compact_text = compact(&buffer_text(&terminal));
    assert!(
        compact_text.contains("●全局模式忽略分流规则，代理流量全部走所选出口"),
        "全局模式选项应与含义之间只空 1 列、无冒号：{compact_text}"
    );
    assert!(
        compact_text.contains("○规则模式按分流规则匹配，未命中流量走所选出口"),
        "规则模式选项应与含义之间只空 1 列、无冒号：{compact_text}"
    );
    assert!(
        !compact_text.contains("规则分流"),
        "代理模式名称应统一为「规则模式」"
    );
    for colon in ["全局模式：", "规则模式："] {
        assert!(
            !compact_text.contains(colon),
            "选项与含义之间不应再有冒号：{colon}"
        );
    }
    let (selected_x, selected_y) = locate(&terminal, "●").expect("未找到选中标签");
    let (_, unselected_y) = locate(&terminal, "○").expect("未找到未选中标签");
    assert_eq!(
        (selected_y as i32 - unselected_y as i32).abs(),
        1,
        "两个模式选项应垂直相邻排列"
    );
    let (_, global_y) = locate(&terminal, "全局模式").expect("未找到全局模式选项");
    let (_, rule_y) = locate(&terminal, "规则模式").expect("未找到规则模式选项");
    assert!(global_y < rule_y, "全局模式应在上、规则模式在下");
    assert_eq!(
        selected_y, global_y,
        "默认代理模式为全局模式，选中标记应落在全局模式行"
    );
    let buffer = terminal.backend().buffer();
    assert_eq!(
        buffer[(selected_x, selected_y)].bg,
        app.theme.accent,
        "选中标签应为强调色底"
    );
    assert_eq!(
        buffer[(selected_x, selected_y)].fg,
        app.theme.ink,
        "选中标签文字应反色"
    );
    let (meaning_x, meaning_y) = locate(&terminal, "忽略分流规则").expect("未找到含义文本");
    assert_eq!(
        buffer[(meaning_x, meaning_y)].bg,
        app.theme.surface,
        "含义文本应保持透明面板底色（不参与选中样式）"
    );
    assert_eq!(
        buffer[(meaning_x - 1, meaning_y)].symbol(),
        " ",
        "选中标签与含义之间应留 1 列空隙"
    );
    assert_eq!(
        buffer[(meaning_x - 1, meaning_y)].bg,
        app.theme.surface,
        "空隙列应保持透明面板底色（不被选中底色覆盖）"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn subscription_address_edit_scrolls_to_tail_with_cursor() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-tail-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let parsed = parse_subscription("trojan://pass@tr.example.com:443#NodeA").expect("解析订阅");
    {
        let mut guard = store.lock().expect("锁定设置");
        guard
            .set_subscription("https://b.bbydy.org/sub?token=secret", &parsed)
            .expect("保存订阅");
    }
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    app.view = View::Subscription;
    app.subscription_focus = SubscriptionField::Subscription;
    app.subscription_editing = true;
    app.subscription_input =
        "https://b.bbydy.org/sub?token=abcdefghijklmnopqrstuvwxyz0123456789".to_string();
    let mut terminal = render_sized(&mut app, 100, 32);
    let compact_text = compact(&buffer_text(&terminal));
    assert!(
        compact_text.contains("efghijklmnopqrstuvwxyz0123456789"),
        "超宽地址应保留尾部：{compact_text}"
    );
    assert!(!compact_text.contains('▏'), "原生光标模式不应绘制字符光标");
    let cursor = terminal
        .backend_mut()
        .get_cursor_position()
        .expect("读取光标位置");
    let needle = "efghijklmnopqrstuvwxyz0123456789";
    let (caret_x, caret_y) = locate(&terminal, needle).expect("未找到地址尾部");
    let edit_row = row_text(&terminal, caret_y);
    assert!(
        !edit_row.contains("https://b.bbydy.org/sub?token="),
        "超宽地址编辑行应裁掉头部，只显示尾部：{edit_row}"
    );
    assert_eq!(
        (cursor.x, cursor.y),
        (caret_x + needle.chars().count() as u16, caret_y),
        "终端光标应停在地址行末尾（尾部文本之后一格）"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn subscription_mode_block_small_terminal_and_meaning_color() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-mode2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    app.view = View::Subscription;

    let terminal = render_sized(&mut app, 72, 22);
    let compact_text = compact(&buffer_text(&terminal));
    for expected in [
        "●全局模式忽略",
        "○规则模式按",
        "当前订阅：尚未配置订阅",
        "暂无订阅，按a添加订阅",
    ] {
        assert!(
            compact_text.contains(expected),
            "72x22 下订阅管理缺少：{expected}\n{compact_text}"
        );
    }
    let (meaning_x, meaning_y) = locate(&terminal, "忽略分流规则").expect("未找到含义文本");
    assert_eq!(
        terminal.backend().buffer()[(meaning_x, meaning_y)].fg,
        app.theme.muted,
        "未聚焦时含义文字应为次要色"
    );

    app.subscription_focus = SubscriptionField::Mode;
    let terminal = render_sized(&mut app, 72, 22);
    let (meaning_x, meaning_y) = locate(&terminal, "忽略分流规则").expect("未找到含义文本");
    assert_eq!(
        terminal.backend().buffer()[(meaning_x, meaning_y)].fg,
        app.theme.muted,
        "含义文字固定为与选项文字一致的次要色（不随聚焦变色）"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn subscription_refresh_block_lists_options_without_description() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-refresh-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    app.view = View::Subscription;

    let terminal = render_sized(&mut app, 100, 32);
    let compact_text = compact(&buffer_text(&terminal));
    for expected in [
        "节点探测",
        "订阅更新",
        "○5分钟",
        "●15分钟",
        "○30分钟",
        "○1小时",
        "●关闭",
        "○6小时",
        "○12小时",
        "○24小时",
        "○每天03:00",
        "下次探测时间：",
        "下次刷新时间：",
    ] {
        assert!(
            compact_text.contains(expected),
            "节点探测与订阅更新应独立展示选项（默认 15 分钟 / 关闭）：缺少 {expected}\n{compact_text}"
        );
    }
    assert!(
        !compact_text.contains("可用节点延迟的周期测速间隔"),
        "节点探测块不应再显示底部说明\n{compact_text}"
    );
    let (first_x, first_y) = locate(&terminal, "○5分钟").expect("未找到 5 分钟选项");
    let (_, third_y) = locate(&terminal, "○1小时").expect("未找到 1 小时选项");
    assert_eq!(first_y, third_y, "四个探测周期选项应在同一行");
    let buffer = terminal.backend().buffer();
    assert_eq!(
        buffer[(first_x, first_y)].bg,
        app.theme.surface,
        "未选中选项应保持透明面板底色（无选中底色）"
    );
    let (selected_x, selected_y) =
        locate(&terminal, "●15分钟").expect("默认选中的应为 15 分钟选项");
    assert_eq!(
        buffer[(selected_x, selected_y)].bg,
        app.theme.accent,
        "选中选项应为强调色底"
    );
    let (delay_next_x, delay_next_y) =
        locate(&terminal, "下次探测时间：").expect("未找到下次探测时间");
    let (_, delay_last_y) = locate(&terminal, "上次探测完成：").expect("未找到上次探测完成");
    let (refresh_next_x, _) =
        locate(&terminal, "下次刷新时间：").expect("未找到下次刷新时间");
    assert_eq!(
        delay_next_y, delay_last_y,
        "节点探测的下次探测时间与上次探测完成应在同一行"
    );
    assert_eq!(
        delay_next_x, refresh_next_x,
        "节点探测时间行左侧应与订阅更新时间行对齐"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn subscription_view_r_refreshes_saved_subscription_or_prompts_when_missing() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-refresh-key-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    app.view = View::Subscription;

    let commands = app.handle_key(KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE));
    assert!(
        commands.is_empty(),
        "未配置订阅时不应提交刷新命令：{commands:?}"
    );
    let message = app
        .toast
        .as_ref()
        .map(|toast| toast.message.clone())
        .unwrap_or_default();
    assert!(
        message.contains("尚未配置订阅地址"),
        "未配置订阅时应给出提示词：{message}"
    );
    assert!(
        message.contains("添加订阅"),
        "提示词应说明后续操作：{message}"
    );
    assert!(
        app.toast
            .as_ref()
            .is_some_and(|toast| toast.level == ToastLevel::Error),
        "未配置订阅时应以错误提示告知无法刷新"
    );

    let parsed = parse_subscription("trojan://pass@tr.example.com:443#NodeA").expect("解析订阅");
    {
        let mut guard = app.store.lock().expect("锁定设置");
        guard
            .set_subscription("https://b.bbydy.org/sub?token=secret", &parsed)
            .expect("保存订阅");
    }
    app.toast = None;

    let commands = app.handle_key(KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE));
    assert_eq!(
        commands,
        vec![AppCommand::RefreshSubscription(
            "https://b.bbydy.org/sub?token=secret".to_string()
        )],
        "已配置订阅时应按保存的地址提交刷新命令：{commands:?}"
    );
    assert!(app.toast.is_none(), "已配置订阅时不应再弹出未配置提示");

    let commands = app.handle_key(KeyEvent::new(KeyCode::Char('r'), KeyModifiers::SHIFT));
    assert_eq!(
        commands,
        vec![AppCommand::RefreshSubscription(
            "https://b.bbydy.org/sub?token=secret".to_string()
        )],
        "SHIFT 不改变 r 刷新选中订阅语义：{commands:?}"
    );
    let commands = app.handle_key(KeyEvent::new(KeyCode::Char('R'), KeyModifiers::SHIFT));
    assert_eq!(
        commands,
        vec![AppCommand::RefreshAllSubscriptions],
        "R 应提交全部刷新命令：{commands:?}"
    );
    let commands = app.handle_key(KeyEvent::new(KeyCode::Char('R'), KeyModifiers::NONE));
    assert_eq!(
        commands,
        vec![AppCommand::RefreshAllSubscriptions],
        "无修饰键的 R 应提交全部刷新命令：{commands:?}"
    );

    app.view = View::Overview;
    for code in [KeyCode::Char('r'), KeyCode::Char('R')] {
        for modifiers in [KeyModifiers::NONE, KeyModifiers::SHIFT] {
            let commands = app.handle_key(KeyEvent::new(code, modifiers));
            assert_eq!(
                commands,
                vec![AppCommand::RefreshAll],
                "其他视图的 r / R 仍为全局刷新：{commands:?}"
            );
        }
    }

    app.view = View::Subscription;
    for (code, modifiers) in [
        (KeyCode::Char('r'), KeyModifiers::CONTROL),
        (KeyCode::Char('r'), KeyModifiers::ALT),
        (KeyCode::Char('r'), KeyModifiers::SUPER),
        (
            KeyCode::Char('R'),
            KeyModifiers::CONTROL | KeyModifiers::SHIFT,
        ),
    ] {
        let commands = app.handle_key(KeyEvent::new(code, modifiers));
        assert_eq!(
            commands,
            vec![AppCommand::RefreshAll],
            "带修饰键的 r / R 在订阅管理视图仍应为全局刷新（{modifiers:?}）：{commands:?}"
        );
    }

    app.subscription_editing = true;
    app.subscription_input = "https://example.com/".to_string();
    let commands = app.handle_key(KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE));
    assert!(
        commands.is_empty(),
        "编辑订阅地址时 r 不应触发刷新：{commands:?}"
    );
    assert!(
        app.subscription_input.ends_with('r'),
        "编辑订阅地址时 r 应作为字符输入：{}",
        app.subscription_input
    );
    app.subscription_editing = false;

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn subscription_health_check_edit_matches_subscription_url_flow() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-health-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    app.view = View::Subscription;
    app.subscription_focus = SubscriptionField::Probe;
    app.probe_field = 1;
    app.sync_texts();

    let terminal = render_sized(&mut app, 100, 32);
    let compact_text = compact(&buffer_text(&terminal));
    assert!(
        compact_text.contains("探测地址")
            && compact_text.contains("http://www.gstatic.com/generate_204"),
        "订阅管理应展示探测地址与默认值：{compact_text}"
    );

    let commands = app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(commands.is_empty(), "Enter 应进入探测地址编辑态");
    assert!(app.health_check_editing, "应进入探测地址编辑态");
    assert_eq!(
        app.health_check_input,
        "http://www.gstatic.com/generate_204"
    );
    app.health_check_input = "https://example.com/health".to_string();
    let commands = app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(
        commands,
        vec![AppCommand::SetHealthCheckUrl(
            "https://example.com/health".to_string()
        )],
        "Enter 应提交探测地址"
    );
    assert!(!app.health_check_editing, "提交后应退出编辑态");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("创建测试运行时");
    let outcome = app
        .execute(AppCommand::SetHealthCheckUrl(
            "https://example.com/health".to_string(),
        ))
        .expect("提交探测地址");
    match outcome {
        vpn_cc::app::CommandOutcome::Background(future) => {
            runtime.block_on(future);
        }
        _ => panic!("探测地址保存应异步执行"),
    }
    {
        let guard = app.store.lock().expect("锁定设置");
        assert_eq!(
            guard.settings().health_check_url,
            "https://example.com/health"
        );
    }

    let commands = app.handle_key(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE));
    assert!(commands.is_empty());
    assert!(app.health_check_editing, "e 应进入探测地址编辑态");
    app.health_check_input = "https://discard.example/health".to_string();
    let _ = app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(!app.health_check_editing, "Esc 应退出编辑态");
    assert_eq!(
        app.health_check_input, "https://example.com/health",
        "Esc 应恢复已保存的探测地址"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn core_info_block_layout_and_inline_dir_edit() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-coreinfo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let _layout = lock_core_layout();
    let mut app = App::new(core, store);
    app.view = View::Core;

    let core_dir = paths::core_dir();
    let expected_file = vpn_cc::core::CoreKind::Mihomo.file_name();
    let core_file = core_dir.join(expected_file);
    let core_guard = CoreFileGuard::new(core_file.clone());

    let terminal = render_sized(&mut app, 120, 32);
    let compact_text = compact(&buffer_text(&terminal));
    for expected in [
        "核心信息",
        "核心类型：●mihomo○xray○sing-box",
        "核心版本：—",
        "核心目录：core",
        "核心文件：—",
        "文件状态",
        "监听端口",
        "7890",
        "进程号",
        "未就绪",
    ] {
        assert!(
            compact_text.contains(expected),
            "核心信息缺少：{expected}\n{compact_text}"
        );
    }
    assert!(!compact_text.contains("核心选择"), "标题应改为「核心信息」");
    let (missing_x, missing_y) = locate(&terminal, "核心文件：—").expect("未找到核心文件占位");
    assert_eq!(
        terminal.backend().buffer()[(missing_x + 10, missing_y)].fg,
        app.theme.danger,
        "未识别到文件时「—」应为红色"
    );
    let (kind_x, kind_y) = locate(&terminal, "核心类型：").expect("未找到核心类型标签");
    assert_eq!(
        terminal.backend().buffer()[(kind_x - 1, kind_y)].symbol(),
        "›",
        "核心类型聚焦时左侧应显示选中指示符 ›"
    );
    assert_eq!(
        terminal.backend().buffer()[(kind_x - 1, kind_y)].fg,
        app.theme.accent,
        "选中指示符应使用强调色"
    );
    let (version_x, _) = locate(&terminal, "核心版本：").expect("未找到核心版本标签");
    assert!(
        version_x > kind_x + 20,
        "核心版本应位于等宽右列（x={version_x}，左列起点 {kind_x}）"
    );
    let buffer = terminal.backend().buffer();
    let mut borders: Vec<u16> = (0..buffer.area.width)
        .filter(|x| buffer[(*x, kind_y)].symbol() == "│")
        .collect();
    borders.sort_unstable();
    borders.dedup();
    let inner_border = borders[borders.len() - 2];
    assert_eq!(
        buffer[(inner_border - 1, kind_y)].symbol(),
        " ",
        "核心信息内容右侧应留 1 列空白"
    );

    std::fs::create_dir_all(&core_dir).expect("创建核心目录");
    write_core_file(&core_file, b"stub");
    let terminal = render_sized(&mut app, 120, 32);
    let compact_text = compact(&buffer_text(&terminal));
    assert!(
        compact_text.contains("文件状态") && compact_text.contains("已就绪"),
        "找到核心文件后运行状态网格应显示已就绪：{compact_text}"
    );
    let (_, status_y) = locate(&terminal, "文件状态").expect("未找到文件状态标签");
    let status_row = compact(&row_text(&terminal, status_y));
    assert!(
        !status_row.contains("未就绪"),
        "找到核心文件后文件状态不应再显示未就绪：{status_row}"
    );
    let relative = core_file
        .strip_prefix(paths::layout_root())
        .map(|value| value.display().to_string())
        .unwrap_or_else(|_| core_file.display().to_string());
    assert!(
        compact_text.contains(&format!("核心文件：{}", compact(&relative))),
        "核心文件应展示相对运行文件的路径（核心目录 + 带后缀文件名）：{compact_text}"
    );
    let (label_x, label_y) = locate(&terminal, "核心文件：").expect("未找到核心文件标签");
    assert_eq!(
        terminal.backend().buffer()[(label_x + 10, label_y)].fg,
        app.theme.success,
        "找到核心文件时文件名应为绿色"
    );
    let _ = std::fs::remove_file(&core_file);

    let terminal = render_sized(&mut app, 100, 32);
    let compact_text = compact(&buffer_text(&terminal));
    assert!(
        compact_text.contains("核心类型：●mihomo○xray…"),
        "100 列下三个类型标签放不下时应依次截断并补 …：{compact_text}"
    );
    let terminal = render_sized(&mut app, 72, 22);
    let compact_text = compact(&buffer_text(&terminal));
    assert!(
        compact_text.contains("核心类型：")
            && compact_text.contains("状态未就绪")
            && compact_text.contains("端口7890"),
        "72x22 下核心信息与运行状态网格仍应可读（窄屏网格用短标签）：{compact_text}"
    );

    app.core_dir_editing = true;
    app.core_dir_input = "core-very-long-directory-name-0123456789".to_string();
    let terminal = render_sized(&mut app, 120, 32);
    let compact_text = compact(&buffer_text(&terminal));
    assert!(
        compact_text.contains("核心目录：") && compact_text.contains("0123456789"),
        "核心目录编辑态应就地显示输入内容：{compact_text}"
    );
    assert!(!compact_text.contains('▏'), "原生光标模式不应绘制字符光标");
    let mut terminal = render_sized(&mut app, 120, 32);
    let cursor = terminal
        .backend_mut()
        .get_cursor_position()
        .expect("读取光标位置");
    let buffer = terminal.backend().buffer();
    assert_eq!(
        buffer[(cursor.x - 1, cursor.y)].symbol(),
        "9",
        "终端光标应紧跟在核心目录输入末尾之后"
    );
    app.core_dir_editing = false;

    app.core_focus = vpn_cc::app::CoreField::Dir;
    let terminal = render_sized(&mut app, 120, 32);
    let (dir_x, dir_y) = locate(&terminal, "核心目录：").expect("未找到核心目录标签");
    assert_eq!(
        terminal.backend().buffer()[(dir_x - 1, dir_y)].symbol(),
        "›",
        "核心目录聚焦时左侧应显示选中指示符 ›"
    );
    assert_eq!(
        terminal.backend().buffer()[(dir_x - 1, dir_y)].fg,
        app.theme.accent,
        "选中指示符应使用强调色"
    );

    let _ = std::fs::remove_file(&core_file);
    drop(core_guard);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn arrow_keys_cycle_refresh_minutes_directionally() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-arrows-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    app.view = View::Subscription;
    app.subscription_focus = SubscriptionField::Probe;

    let right = app.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
    assert_eq!(
        right,
        vec![AppCommand::SetRefreshMinutes(60)],
        "右键应切到下一个选项（30 → 60）"
    );
    let left = app.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
    assert_eq!(
        left,
        vec![AppCommand::SetRefreshMinutes(15)],
        "左键应切到上一个选项（30 → 15）"
    );
    let enter = app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(
        enter,
        vec![AppCommand::SetRefreshMinutes(60)],
        "Enter 仍切到下一个选项"
    );

    app.subscription_focus = SubscriptionField::SubscriptionRefresh;
    let refresh_right = app.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
    assert_eq!(
        refresh_right,
        vec![AppCommand::SetSubscriptionRefreshHours(6)],
        "右键应从关闭切到 6 小时"
    );
    let refresh_left = app.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
    assert_eq!(
        refresh_left,
        vec![AppCommand::SetSubscriptionRefreshHours(24)],
        "左键应从关闭循环到 24 小时"
    );

    app.subscription_focus = SubscriptionField::Mode;
    let mode_left = app.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
    assert!(mode_left.is_empty(), "全局模式已是第一项，左键不应再切换");
    let mode_right = app.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
    assert_eq!(
        mode_right,
        vec![AppCommand::SetMode(ProxyMode::Rule)],
        "右键应切到下一个模式（全局 → 规则）"
    );
    {
        let mut store = app.store.lock().expect("锁定设置");
        store
            .set_proxy_mode(ProxyMode::Rule)
            .expect("切换到规则模式");
    }
    let mode_right = app.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
    assert!(
        mode_right.is_empty(),
        "规则模式已是最后一项，右键不应再切换"
    );
    let mode_left = app.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
    assert_eq!(
        mode_left,
        vec![AppCommand::SetMode(ProxyMode::Global)],
        "左键应切到上一个模式（规则 → 全局）"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn platform_block_shows_detected_info_and_cycles_two_fields() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-platform-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    app.view = View::Core;

    let terminal = render_sized(&mut app, 120, 32);
    let compact_text = compact(&buffer_text(&terminal));
    assert!(
        compact_text.contains("系统平台")
            && compact_text.contains("平台类型：—")
            && compact_text.contains("处理器：—")
            && compact_text.contains("运行内存：—")
            && compact_text.contains("检测时间：—"),
        "未探测时系统平台四个字段应为 —：{compact_text}"
    );

    app.platform_info = vpn_cc::platform_info::PlatformInfo {
        platform: "macOS 27.3".to_string(),
        detected_at: "2026-12-19 16:40".to_string(),
        cpu: "Apple M1 Pro（10 核）".to_string(),
        memory: "32.0 GB".to_string(),
    };
    let terminal = render_sized(&mut app, 120, 32);
    let compact_text = compact(&buffer_text(&terminal));
    for expected in [
        "系统平台",
        "平台类型：macOS 27.3",
        "处理器：Apple M1 Pro（10 核）",
        "运行内存：32.0 GB",
        "检测时间：2026-12-19 16:40",
    ] {
        let expected = compact(expected);
        assert!(
            compact_text.contains(&expected),
            "系统平台缺少：{expected}\n{compact_text}"
        );
    }
    let (platform_x, platform_y) = locate(&terminal, "平台类型：").expect("未找到平台类型标签");
    let (detected_x, _) = locate(&terminal, "检测时间：").expect("未找到检测时间标签");
    assert!(
        detected_x > platform_x + 20,
        "检测时间应位于等宽右列（x={detected_x}，左列起点 {platform_x}）"
    );
    let (cpu_x, cpu_y) = locate(&terminal, "处理器：").expect("未找到处理器标签");
    let (memory_x, memory_y) = locate(&terminal, "运行内存：").expect("未找到运行内存标签");
    assert_eq!(platform_y, cpu_y, "处理器应与平台类型同一行");
    assert_eq!(
        cpu_x, detected_x,
        "处理器应与检测时间同处右列起点（{cpu_x} vs {detected_x}）"
    );
    assert_eq!(platform_y + 1, memory_y, "运行内存应在平台类型下一行");
    assert_eq!(memory_x, platform_x, "运行内存应与平台类型同处左列起点");

    app.core_focus = vpn_cc::app::CoreField::Kind;
    for _ in 0..5 {
        app.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    }
    assert_eq!(
        app.core_focus,
        vpn_cc::app::CoreField::Cdn,
        "五次下移（核心类型 → 核心目录 → 监听端口 → 流量接管 → 存储位置 → CDN 加速）应聚焦到 CDN 加速面板"
    );
    for _ in 0..app.cdn_row_count() {
        app.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    }
    assert_eq!(
        app.core_focus,
        vpn_cc::app::CoreField::Download,
        "CDN 面板末尾继续下移应聚焦到核心列表面板"
    );
    for _ in 0..vpn_cc::app::InstallTarget::ALL.len() {
        app.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    }
    assert_eq!(
        app.core_focus,
        vpn_cc::app::CoreField::Lan,
        "核心列表末尾继续下移应聚焦到局域网共享面板"
    );
    app.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    assert_eq!(
        app.core_focus,
        vpn_cc::app::CoreField::Kind,
        "局域网共享面板继续下移应回到核心类型"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cdn_and_core_list_panels_and_keys() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-extend-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let _layout = lock_core_layout();
    let mut app = App::new(core, store);
    app.view = View::Core;
    app.core_focus = vpn_cc::app::CoreField::Cdn;

    let terminal = render_sized(&mut app, 120, 40);
    let compact_text = compact(&buffer_text(&terminal));
    for expected in [
        "CDN加速",
        "CDN模式：●混合探索○直链优先○镜像优先",
        "下载线路",
        "类型",
        "延迟",
        "gh-proxy.com",
        "ghfast.top",
        "hub.gitmirror.com",
        "gh-proxy.net",
        "ghfile.geekertao.top",
        "GitHub直连",
        "核心列表",
        "软件",
        "状态",
        "路径/操作",
        "进度",
        "mihomo",
        "xray",
        "sing-box",
        "Geo数据",
    ] {
        assert!(
            compact_text.contains(expected),
            "两个面板缺少：{expected}\n{compact_text}"
        );
    }
    assert!(
        !compact_text.contains("拓展核心")
            && !compact_text.contains("核心下载")
            && !compact_text.contains("CDN镜像列表"),
        "标题应为「CDN 加速」与「核心列表」，且面板内不再有小标题「CDN 镜像列表」\n{compact_text}"
    );

    let buffer = terminal.backend().buffer();
    let row_of = |needle: &str| -> u16 {
        (0..40u16)
            .find(|y| compact(&row_text(&terminal, *y)).contains(needle))
            .unwrap_or_else(|| panic!("未找到含 {needle} 的行"))
    };
    let row_after = |start: u16, needle: &str| -> u16 {
        (start..40u16)
            .find(|y| compact(&row_text(&terminal, *y)).contains(needle))
            .unwrap_or_else(|| panic!("第 {start} 行之后未找到含 {needle} 的行"))
    };
    let x_of = |y: u16, needle: &str| -> u16 {
        let cells: Vec<(char, u16)> = (0..120u16)
            .filter_map(|x| {
                let symbol = buffer[(x, y)].symbol().to_string();
                let ch = symbol.chars().next()?;
                (ch != ' ').then_some((ch, x))
            })
            .collect();
        let wanted: Vec<char> = needle.chars().collect();
        cells
            .windows(wanted.len())
            .find(|window| window.iter().zip(&wanted).all(|((ch, _), want)| ch == want))
            .map(|window| window[0].1)
            .unwrap_or_else(|| {
                let dump: String = cells.iter().map(|(ch, _)| *ch).collect();
                panic!("行 {y} 未找到 {needle}：{dump}")
            })
    };

    let mode_y = row_of("CDN模式：");
    let cdn_header_row_y = row_of("下载线路");
    assert_eq!(
        cdn_header_row_y,
        mode_y + 2,
        "CDN模式行与镜像列表表头之间应空一行"
    );
    assert!(
        (30..118u16).all(|x| buffer[(x, mode_y + 1)].symbol() == " "),
        "CDN模式行与镜像列表之间的空行不应有任何内容"
    );
    assert!(
        compact(&row_text(&terminal, mode_y - 1)).contains("CDN加速"),
        "CDN模式行上方应直接是面板标题边框（模式行自身不再套边框）"
    );
    let mode_caret_x = x_of(mode_y, "›");
    assert_eq!(
        buffer[(mode_caret_x - 1, mode_y)].symbol(),
        "│",
        "CDN模式行左侧不应再留空格：选择列应紧贴面板左边框"
    );
    let first_mirror_y = row_after(cdn_header_row_y + 1, "gh-proxy.com");
    let name_caret_x = x_of(first_mirror_y, "gh-proxy.com");
    assert_eq!(
        buffer[(name_caret_x - 1, first_mirror_y)].symbol(),
        " ",
        "未选中的镜像行选择列占 1 列空白"
    );
    assert_eq!(
        buffer[(name_caret_x - 2, first_mirror_y)].symbol(),
        "│",
        "镜像行选择列紧贴面板左边框（无额外左侧空格）"
    );
    assert_eq!(
        name_caret_x,
        mode_caret_x + 1,
        "镜像行名称列应比模式行选择列右移 1 列（选择列占 1 列）"
    );

    let cdn_header_y = row_of("下载线路");
    let core_list_y = row_of("核心列表");
    let cdn_panel_text = (cdn_header_y..core_list_y)
        .map(|y| compact(&row_text(&terminal, y)))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !cdn_panel_text.contains("已找到") && !cdn_panel_text.contains("未找到"),
        "旧「拓展核心」的已找到/未找到列表应移除\n{cdn_panel_text}"
    );
    let cdn_kind_x = x_of(cdn_header_y, "类型");
    let cdn_delay_x = x_of(cdn_header_y, "延迟");
    for label in [
        "gh-proxy.com",
        "ghfast.top",
        "hub.gitmirror.com",
        "gh-proxy.net",
        "ghfile.geekertao.top",
        "GitHub直连",
    ] {
        let y = row_after(cdn_header_y + 1, label);
        assert_eq!(x_of(y, "—"), cdn_delay_x, "{label} 的延迟列应与表头对齐");
        if label != "GitHub直连" {
            assert_eq!(x_of(y, "镜像"), cdn_kind_x, "{label} 的类型列应与表头对齐");
        }
    }

    let header_y = row_of("路径/操作");
    let header_status_x = x_of(header_y, "状态");
    let header_path_x = x_of(header_y, "路径/操作");
    let header_progress_x = x_of(header_y, "进度");
    for label in ["mihomo", "xray", "sing-box", "Geo数据"] {
        let y = row_after(header_y + 1, label);
        let row = compact(&row_text(&terminal, y));
        let installed = row.contains("已就绪");
        let needle = if installed {
            "已就绪"
        } else if row.contains("校验失败") {
            "校验失败"
        } else {
            "未就绪"
        };
        assert_eq!(
            x_of(y, needle),
            header_status_x,
            "{label} 的状态列应与表头「状态」对齐"
        );
        assert_eq!(
            x_of(y, label),
            31,
            "{label} 的名称列起点应一致（仅 1 列选择列）"
        );
        if installed {
            assert!(
                row.contains("██████████100%"),
                "{label} 已就绪行的进度应为满条 100%：{row}"
            );
        } else {
            assert!(
                row.contains("░░░░░░░░░░0%"),
                "{label} 未就绪行的进度应为空条 0%：{row}"
            );
        }
        let bar = if row.contains("██████████") {
            "██████████"
        } else {
            "░░░░░░░░░░"
        };
        assert_eq!(
            x_of(y, bar),
            header_progress_x,
            "{label} 的进度条应与表头「进度」左对齐"
        );
        if row.contains("core/") {
            assert_eq!(
                x_of(y, "core/"),
                header_path_x,
                "{label} 的路径应与表头「路径 / 操作」左对齐"
            );
        } else if row.contains("data/") {
            assert_eq!(
                x_of(y, "data/"),
                header_path_x,
                "{label} 的路径应与表头「路径 / 操作」左对齐"
            );
        }
    }

    app.core_focus = vpn_cc::app::CoreField::Download;
    app.list_selected = 0;
    let terminal = render_sized(&mut app, 120, 40);
    let compact_text = compact(&buffer_text(&terminal));
    assert!(
        compact_text.contains("›mihomo"),
        "选中的下载项应有 › 标记：{compact_text}"
    );
    {
        let sel_buffer = terminal.backend().buffer();
        let header_row = (0..40u16)
            .find(|y| compact(&row_text(&terminal, *y)).contains("路径/操作"))
            .expect("未找到核心列表表头");
        let path_x = (0..120u16)
            .find(|x| sel_buffer[(*x, header_row)].symbol() == "路")
            .expect("未找到表头路径列");
        let row_y = (header_row + 1..40u16)
            .find(|y| compact(&row_text(&terminal, *y)).contains("mihomo"))
            .expect("未找到 mihomo 行");
        assert_ne!(
            sel_buffer[(path_x, row_y)].symbol(),
            " ",
            "选中的下载项在「路径 / 操作」列起点应有内容（Enter 下载 / 更新提示 / 安装路径），证明该列与表头左对齐"
        );
    }

    app.install_tasks = vec![vpn_cc::app::InstallTask {
        target: vpn_cc::app::InstallTarget::Core(vpn_cc::core::CoreKind::Xray),
        percent: Some(45),
        speed: Some("1.8 MB/s".to_string()),
    }];
    let terminal = render_sized(&mut app, 120, 40);
    let compact_text = compact(&buffer_text(&terminal));
    assert!(
        compact_text.contains("█████░░░░░45%1.8MB/s"),
        "下载中进度列应显示 10 格进度条、百分比，并在百分比之后显示速度：{compact_text}"
    );
    assert!(
        !compact_text.contains("线路不可用") && !compact_text.contains("[mihomo]"),
        "状态列只保留规范文件状态，不显示下载子命令输出：{compact_text}"
    );
    assert!(
        compact_text.contains("Esc取消"),
        "下载中选中行只提示 Esc 取消，不再内嵌下载日志：{compact_text}"
    );
    app.install_tasks = vec![vpn_cc::app::InstallTask {
        target: vpn_cc::app::InstallTarget::Core(vpn_cc::core::CoreKind::Xray),
        percent: Some(100),
        speed: Some("1.8 MB/s".to_string()),
    }];
    let terminal = render_sized(&mut app, 120, 40);
    let compact_text = compact(&buffer_text(&terminal));
    assert!(
        !compact_text.contains("/s"),
        "下载结束（100%）后的安装阶段不应再显示速度：{compact_text}"
    );
    app.install_tasks = vec![vpn_cc::app::InstallTask {
        target: vpn_cc::app::InstallTarget::Core(vpn_cc::core::CoreKind::Mihomo),
        percent: Some(45),
        speed: Some("12.3 MB/s".to_string()),
    }];
    let terminal = render_sized(&mut app, 120, 40);
    let compact_text = compact(&buffer_text(&terminal));
    assert!(
        compact_text.contains("█████░░░░░45%12.3MB/s"),
        "进度列应能完整容纳两位整数速度：{compact_text}"
    );
    app.install_tasks.clear();

    for target in [
        vpn_cc::app::InstallTarget::Core(vpn_cc::core::CoreKind::Mihomo),
        vpn_cc::app::InstallTarget::Core(vpn_cc::core::CoreKind::Xray),
    ] {
        app.install_failed = vec![(target, "下载文件大小异常".to_string())];
        let terminal = render_sized(&mut app, 120, 40);
        assert!(
            compact(&buffer_text(&terminal)).contains("下载失败：下载文件大小异常"),
            "{} 下载失败应在「路径 / 操作」列简洁展示原因",
            target.label()
        );
    }
    app.install_failed.clear();

    app.update_state.clear();
    if let Some(index) = (0..vpn_cc::app::InstallTarget::ALL.len())
        .find(|index| !app.target_installed(vpn_cc::app::InstallTarget::ALL[*index]))
    {
        app.list_selected = index;
        let commands = app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(
            commands,
            vec![vpn_cc::app::AppCommand::InstallCore(
                vpn_cc::app::InstallTarget::ALL[index]
            )],
            "未就绪项按 Enter 应触发下载"
        );
    }
    if let Some(index) = (0..vpn_cc::app::InstallTarget::ALL.len())
        .find(|index| app.target_installed(vpn_cc::app::InstallTarget::ALL[*index]))
    {
        app.list_selected = index;
        app.toast = None;
        let commands = app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(commands.is_empty(), "已就绪项按 Enter 不应重新下载");
        assert!(
            app.toast
                .as_ref()
                .is_some_and(|toast| toast.message.contains("已就绪")),
            "已就绪项按 Enter 应提示无需重新下载"
        );
    }
    app.list_selected = 0;
    let commands = app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE));
    assert_eq!(
        commands,
        vec![vpn_cc::app::AppCommand::CheckUpdates],
        "首次按 u 应检查最新版本"
    );
    app.update_state.insert(
        vpn_cc::app::InstallTarget::Core(vpn_cc::core::CoreKind::Mihomo),
        vpn_cc::app::UpdateState::UpToDate("v1.19.35".to_string()),
    );
    app.update_state.insert(
        vpn_cc::app::InstallTarget::Core(vpn_cc::core::CoreKind::Xray),
        vpn_cc::app::UpdateState::Newer {
            current: "26.11.8".to_string(),
            latest: "v26.11.9".to_string(),
        },
    );
    app.list_selected = 1;
    if app.target_installed(vpn_cc::app::InstallTarget::Core(
        vpn_cc::core::CoreKind::Xray,
    )) {
        let terminal = render_sized(&mut app, 120, 40);
        assert!(
            compact(&buffer_text(&terminal)).contains("按u更新→v26.11.9"),
            "有新版本的已就绪项选中时应提示按 u 更新"
        );
    }
    let commands = app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE));
    assert_eq!(
        commands,
        vec![vpn_cc::app::AppCommand::InstallCore(
            vpn_cc::app::InstallTarget::Core(vpn_cc::core::CoreKind::Xray)
        )],
        "选中可更新项按 u 应触发更新下载"
    );
    app.list_selected = 0;
    app.toast = None;
    let commands = app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE));
    assert!(commands.is_empty(), "已是最新版本时按 u 不触发下载");
    assert!(
        app.toast
            .as_ref()
            .is_some_and(|toast| toast.message.contains("已是最新版本")),
        "已是最新版本时按 u 应提示已是最新"
    );
    app.update_state.clear();
    app.list_selected = 3;
    app.toast = None;
    let commands = app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE));
    if app.target_installed(vpn_cc::app::InstallTarget::Geo) {
        assert_eq!(
            commands,
            vec![vpn_cc::app::AppCommand::InstallCore(
                vpn_cc::app::InstallTarget::Geo
            )],
            "已就绪的 Geo 数据按 u 应直接触发重新下载"
        );
        assert!(
            app.toast
                .as_ref()
                .is_some_and(|toast| toast.message.contains("正在更新 Geo 数据")),
            "Geo 更新应提示无版本号直接重新下载"
        );
        app.apply_background(vpn_cc::app::BackgroundResult {
            level: vpn_cc::app::ToastLevel::Info,
            message: String::new(),
            refresh: false,
            settings_saved: false,
            subscription_refresh_failed: false,
            core_version: None,
            platform_info: None,
            mirror_probe: None,
            install_done: None,
            install_failed: None,
            update_versions: Some(vpn_cc::app::UpdateCheckOutcome {
                versions: vec![(vpn_cc::app::InstallTarget::Geo, None)],
                failed_local: Vec::new(),
                failed_latest: Vec::new(),
            }),
            rules_saved: false,
            core_kind_changed: false,
            rule_test: None,
        });
        assert_eq!(
            app.update_state.get(&vpn_cc::app::InstallTarget::Geo),
            Some(&vpn_cc::app::UpdateState::NoVersion),
            "版本检查后已就绪的 Geo 应标记为无版本号（可随时按 u 更新）"
        );
        let terminal = render_sized(&mut app, 120, 40);
        assert!(
            compact(&buffer_text(&terminal)).contains("按u重新下载（无版本号）"),
            "已就绪 Geo 选中行应提示按 u 重新下载（无版本号）"
        );
    } else {
        assert!(commands.is_empty(), "未就绪 Geo 时按 u 不应下载");
        assert!(
            app.toast
                .as_ref()
                .is_some_and(|toast| toast.message.contains("未就绪")),
            "未就绪 Geo 按 u 应提示按 Enter 下载"
        );
    }
    app.update_state.clear();
    app.list_selected = 0;

    app.install_tasks = vec![vpn_cc::app::InstallTask {
        target: vpn_cc::app::InstallTarget::Core(vpn_cc::core::CoreKind::Xray),
        percent: Some(10),
        speed: None,
    }];
    app.toast = None;
    app.list_selected = 0;
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(
        app.toast
            .as_ref()
            .is_some_and(|toast| toast.message.contains("Esc 可取消下载")),
        "未选中正在下载的项时按 Esc 应提示如何取消"
    );
    assert!(
        !app.install_tasks.is_empty(),
        "未命中下载项时 Esc 不应清掉下载任务"
    );
    app.list_selected = 1;
    app.toast = None;
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(
        !app.install_tasks.is_empty(),
        "测试环境没有真实下载进程，Esc 取消请求不应误清任务"
    );
    app.install_tasks.clear();
    app.list_selected = 0;
    let commands = app.handle_key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
    assert!(commands.is_empty());
    assert_eq!(
        app.core_focus,
        vpn_cc::app::CoreField::Cdn,
        "核心列表首行上移应回到 CDN 加速面板"
    );

    app.core_focus = vpn_cc::app::CoreField::Cdn;
    app.cdn_selected = 1;
    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(
        app.mirror_edit
            .as_ref()
            .is_some_and(|edit| !edit.is_new && edit.index == 0),
        "在镜像行上按 Enter 应进入编辑"
    );
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(app.mirror_edit.is_none(), "Esc 应取消编辑");

    {
        let terminal = render_sized(&mut app, 72, 22);
        let compact_text = compact(&buffer_text(&terminal));
        assert!(
            compact_text.contains("CDN模式：●混合探索○直链优先○镜像优先"),
            "72 列下 CDN模式行应在左右各留 1 空格后仍完整显示：{compact_text}"
        );
    }
    app.cdn_selected = 0;
    app.handle_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE));
    assert_eq!(
        app.mirror_mode(),
        vpn_cc::install::MirrorMode::Direct,
        "m 应把 CDN 模式切到直链优先"
    );
    let terminal = render_sized(&mut app, 120, 40);
    assert!(
        compact(&buffer_text(&terminal)).contains("CDN模式：○混合探索●直链优先○镜像优先"),
        "直链优先应在模式行显示为选中"
    );
    app.handle_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE));
    assert_eq!(
        app.mirror_mode(),
        vpn_cc::install::MirrorMode::Mirror,
        "再按 m 应切到镜像优先"
    );
    app.handle_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE));
    assert_eq!(
        app.mirror_mode(),
        vpn_cc::install::MirrorMode::Mixed,
        "第三次按 m 应回到默认的混合探索"
    );
    app.cdn_selected = 0;
    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(
        app.mirror_mode(),
        vpn_cc::install::MirrorMode::Direct,
        "在模式行按 Enter 应切到下一个模式"
    );
    let commands = app.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
    assert!(commands.is_empty());
    assert_eq!(
        app.mirror_mode(),
        vpn_cc::install::MirrorMode::Mixed,
        "在模式行按 ← 应切到上一个模式（直链优先 → 混合探索）"
    );
    let commands = app.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
    assert!(commands.is_empty());
    assert_eq!(
        app.mirror_mode(),
        vpn_cc::install::MirrorMode::Direct,
        "在模式行按 → 应切到下一个模式（混合探索 → 直链优先）"
    );
    app.handle_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE));
    app.cdn_selected = 1;

    app.handle_key(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE));
    assert!(
        app.mirror_edit.as_ref().is_some_and(|edit| edit.is_new),
        "a 应进入追加镜像编辑"
    );
    for ch in "https://mirror.example.com".chars() {
        app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
    }
    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(app.mirror_edit.is_none(), "Enter 应结束编辑");
    assert!(
        app.mirrors()
            .iter()
            .any(|item| item == "https://mirror.example.com/"),
        "追加的镜像应规范化并保存：{:?}",
        app.mirrors()
    );
    assert_eq!(app.cdn_row_count(), 1 + 6 + 1, "模式行 + 6 条镜像 + 直连");

    app.handle_key(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE));
    for ch in "ftp://bad".chars() {
        app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
    }
    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(app.mirror_edit.is_some(), "非法镜像应保留编辑态并提示错误");
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(app.mirror_edit.is_none(), "Esc 应取消编辑");
    assert_eq!(app.mirrors().len(), 6, "非法镜像不应被保存");

    app.cdn_selected = 1 + 3;
    app.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
    assert_eq!(app.mirrors().len(), 5, "d 应删除选中的镜像");

    app.cdn_selected = 1 + app.mirrors().len();
    app.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
    assert_eq!(app.mirrors().len(), 5, "直连行不可删除");

    let commands = app.handle_key(KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE));
    assert_eq!(
        commands,
        vec![vpn_cc::app::AppCommand::ProbeMirrors],
        "t 应触发镜像探测"
    );
    app.mirror_probe.insert(
        "https://gh-proxy.com/".to_string(),
        vpn_cc::app::MirrorProbeState::Ok(320),
    );
    app.mirror_probe.insert(
        "https://ghfast.top/".to_string(),
        vpn_cc::app::MirrorProbeState::Failed("超时 20s".to_string()),
    );
    app.cdn_selected = 1;
    let terminal = render_sized(&mut app, 120, 40);
    let compact_text = compact(&buffer_text(&terminal));
    assert!(
        compact_text.contains("✓320ms") && compact_text.contains("✗超时20s"),
        "镜像行应显示探测结果：{compact_text}"
    );

    app.cdn_selected = 1;
    let selected_terminal = render_sized(&mut app, 120, 40);
    let selected_buffer = selected_terminal.backend().buffer();
    let selected_y = (0..40u16)
        .find(|y| compact(&row_text(&selected_terminal, *y)).contains("gh-proxy.com"))
        .expect("未找到 gh-proxy.com 行");
    let selected_x = (0..120u16)
        .find(|x| selected_buffer[(*x, selected_y)].symbol() == "g")
        .expect("未找到选中镜像名");
    let border_cells: Vec<u16> = (29..119u16)
        .filter(|x| selected_buffer[(*x, selected_y)].symbol() == "│")
        .collect();
    let inner_left = border_cells[0] + 1;
    let inner_right = border_cells[border_cells.len() - 1] - 1;
    assert_eq!(
        selected_buffer[(inner_left, selected_y)].bg,
        app.theme.highlight_bg,
        "背景色：选中行从面板左内边界起就应铺主题选中背景色"
    );
    assert_eq!(
        selected_buffer[(inner_right, selected_y)].bg,
        app.theme.highlight_bg,
        "背景色：选中行背景应铺满整行直到面板右内边界（不是只铺到最后一个文字）"
    );
    assert_eq!(
        selected_buffer[(selected_x, selected_y)].bg,
        app.theme.highlight_bg,
        "背景色：第一列为主题选中背景色"
    );
    assert_eq!(
        selected_buffer[(selected_x, selected_y)].fg,
        app.theme.fg,
        "前景色：选中行的下载线路文字应为默认前景色而不是强调色"
    );
    let other_y = (0..40u16)
        .find(|y| compact(&row_text(&selected_terminal, *y)).contains("ghfast.top"))
        .expect("未找到 ghfast.top 行");
    let other_x = (0..120u16)
        .find(|x| selected_buffer[(*x, other_y)].symbol() == "g")
        .expect("未找到未选中镜像名");
    assert_eq!(
        selected_buffer[(other_x, other_y)].bg,
        app.theme.surface,
        "未选中的镜像行保持透明面板底色"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proxy_port_cell_edits_right_aligned_and_saves() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-port-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    app.view = View::Core;

    let terminal = render_sized(&mut app, 120, 32);
    let compact_text = compact(&buffer_text(&terminal));
    assert!(
        compact_text.contains("监听端口7890"),
        "运行状态网格应显示监听端口且只显示端口号：{compact_text}"
    );

    let (port_label_x, port_label_y) = locate(&terminal, "监听端口").expect("未找到监听端口标签");
    let digit_x = (port_label_x..port_label_x + 30)
        .find(|x| terminal.backend().buffer()[(*x, port_label_y)].symbol() == "7")
        .expect("未找到端口号");
    assert_eq!(
        terminal.backend().buffer()[(digit_x + 4, port_label_y)].symbol(),
        " ",
        "信息格数值与右边框之间只留 1 个空格"
    );
    assert_eq!(
        terminal.backend().buffer()[(digit_x + 5, port_label_y)].symbol(),
        "│",
        "端口号后 1 个空格即为信息格右边框"
    );

    app.core_focus = vpn_cc::app::CoreField::Port;
    let terminal = render_sized(&mut app, 120, 32);
    let (port_x, port_y) = locate(&terminal, "监听端口").expect("未找到监听端口标签");
    assert_eq!(
        terminal.backend().buffer()[(port_x - 2, port_y)].fg,
        app.theme.accent,
        "聚焦监听端口时该信息格边框应为强调色"
    );

    let commands = app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(commands.is_empty(), "Enter 只进入编辑态");
    assert!(app.port_editing, "Enter 应进入监听端口编辑态");
    assert_eq!(app.port_input, "7890");

    app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    for ch in "8080".chars() {
        app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
    }
    app.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE));
    assert_eq!(app.port_input, "8080", "监听端口只接受数字");

    let mut terminal = render_sized(&mut app, 120, 32);
    let (value_x, value_y, border_x) = {
        let buffer = terminal.backend().buffer();
        let (value_x, value_y) = locate(&terminal, "8080").expect("未找到端口输入值");
        let border_x = ((value_x + 1)..(value_x + 8))
            .find(|x| buffer[(*x, value_y)].symbol() == "│")
            .expect("未找到信息格右边框");
        assert_eq!(
            buffer[(value_x + 4, value_y)].symbol(),
            " ",
            "光标应停在端口号后 1 列空白"
        );
        let (label_x, _) = locate(&terminal, "监听端口").expect("未找到监听端口标签");
        let between: String = ((label_x + 8)..value_x)
            .map(|x| buffer[(x, value_y)].symbol().to_string())
            .collect();
        assert!(
            between.trim().is_empty(),
            "端口号前方应为填充空白（右对齐）：[{between}]"
        );
        (value_x, value_y, border_x)
    };
    assert_eq!(
        border_x,
        value_x + 5,
        "值与右侧边框之间只留 1 个空格（边框距端口号 {border_x} 列）"
    );
    let cursor = terminal
        .backend_mut()
        .get_cursor_position()
        .expect("读取光标位置");
    assert_eq!(
        (cursor.x, cursor.y),
        (value_x + 4, value_y),
        "终端光标应停在端口号之后的空白格上"
    );

    let commands = app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(
        commands,
        vec![vpn_cc::app::AppCommand::SetProxyPort(8080)],
        "Enter 应提交新端口"
    );
    assert!(!app.port_editing);
    app.execute(commands[0].clone()).expect("执行命令");
    assert_eq!(
        vpn_cc::store::lock_store(&app.store).settings().mixed_port,
        8080,
        "新端口应写入设置"
    );
    assert_eq!(app.status.mixed_port, 8080, "状态应刷新为新端口");

    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    app.handle_key(KeyEvent::new(KeyCode::Char('0'), KeyModifiers::NONE));
    let commands = app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(commands.is_empty(), "非法端口不应提交");
    assert!(
        app.toast
            .as_ref()
            .is_some_and(|toast| toast.level == vpn_cc::app::ToastLevel::Error),
        "非法端口应弹出错误提示"
    );
    assert_eq!(
        vpn_cc::store::lock_store(&app.store).settings().mixed_port,
        8080,
        "非法端口不应写入设置"
    );

    app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    app.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(!app.port_editing, "Esc 应取消编辑");

    app.core_focus = vpn_cc::app::CoreField::Dir;
    let commands = app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(
        commands.is_empty() && app.core_dir_editing,
        "Enter 进入核心目录编辑"
    );
    app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    for ch in "/data/vpn-cores".chars() {
        app.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
    }
    let commands = app.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(
        commands,
        vec![vpn_cc::app::AppCommand::SetCoreDir(
            "/data/vpn-cores".to_string()
        )],
        "绝对路径应原样提交"
    );
    // 不执行 SetCoreDir：该命令会改写进程级核心目录并写入配置目录的 .env，影响同进程其他测试
    assert_eq!(
        vpn_cc::paths::normalize_core_dir("/data/vpn-cores"),
        "/data/vpn-cores"
    );
    assert_eq!(
        vpn_cc::paths::resolve_core_dir(
            std::path::Path::new("/opt/vpn-cc"),
            Some("/data/vpn-cores")
        ),
        std::path::PathBuf::from("/data/vpn-cores"),
        "绝对路径应被识别为绝对目录"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lan_share_block_layout_and_toggle() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-lan-ui-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    app.view = View::Core;
    app.core_focus = vpn_cc::app::CoreField::Lan;

    let terminal = render_sized(&mut app, 120, 44);
    let compact_text = compact(&buffer_text(&terminal));
    for expected in [
        "局域共享",
        "共享状态",
        "未开启",
        "已开启",
        "监听地址",
        "127.0.0.1:7890",
        "防火墙",
        "共享状态：",
        "监听地址：",
        "防火墙：",
        "未知",
        "序号",
        "代理地址",
        "代理状态",
        "未启动",
    ] {
        assert!(
            compact_text.contains(expected),
            "局域网共享区块缺少：{expected}\n{compact_text}"
        );
    }

    let row_y = (0..44u16)
        .find(|y| {
            let row = compact(&row_text(&terminal, *y));
            row.contains("共享状态") && row.contains("未开启") && row.contains("已开启")
        })
        .expect("未找到局域网共享第一行");
    let header_y = (0..44u16)
        .find(|y| compact(&row_text(&terminal, *y)).contains("序号代理地址代理状态"))
        .expect("未找到代理列表表头");
    assert_eq!(
        header_y,
        row_y + 2,
        "第一行与第二行（代理列表）之间应留一行空行"
    );
    let buffer = terminal.backend().buffer();
    let content_x = (0..120u16)
        .find(|x| buffer[(*x, row_y)].symbol() == "共")
        .expect("未找到局域网共享内容起点");
    let left_border = (0..content_x)
        .rev()
        .find(|x| buffer[(*x, row_y)].symbol() == "│")
        .expect("未找到左边框");
    let right_border = (content_x..120u16)
        .find(|x| buffer[(*x, row_y)].symbol() == "│")
        .expect("未找到右边框");
    let inner_start = left_border + 2;
    let table_width = right_border - left_border - 3;
    let third = table_width / 3;
    let listen_x = (0..120u16)
        .find(|x| buffer[(*x, row_y)].symbol() == "监")
        .expect("未找到监听地址列");
    let firewall_x = (0..120u16)
        .find(|x| buffer[(*x, row_y)].symbol() == "防")
        .expect("未找到防火墙列");
    assert!(
        (i32::from(listen_x) - i32::from(inner_start + third)).abs() <= 1,
        "监听地址应位于第 2 列起点：x={listen_x}"
    );
    assert!(
        (i32::from(firewall_x) - i32::from(inner_start + third * 2)).abs() <= 1,
        "防火墙应位于第 3 列起点：x={firewall_x}"
    );
    let blank_y = row_y + 1;
    for x in left_border + 1..right_border {
        assert_eq!(
            buffer[(x, blank_y)].symbol(),
            " ",
            "空行第 {x} 列不应有内容"
        );
    }
    assert_eq!(
        buffer[(left_border + 1, row_y)].symbol(),
        "›",
        "共享状态聚焦时左侧应显示选中指示符 ›"
    );
    assert_eq!(
        buffer[(left_border + 1, row_y)].fg,
        app.theme.accent,
        "选中指示符应使用强调色"
    );
    assert_eq!(
        buffer[(left_border + 2, row_y)].symbol(),
        "共",
        "内容应从左边框后第 2 列开始"
    );
    assert_eq!(
        buffer[(right_border - 1, row_y)].symbol(),
        " ",
        "内容右侧应留一个空格"
    );
    let buffer = terminal.backend().buffer();
    let selected_dot = (0..120u16)
        .find(|x| buffer[(*x, row_y)].symbol() == "●")
        .expect("未找到共享状态选中圆点");
    assert_eq!(
        buffer[(selected_dot - 1, row_y)].bg,
        app.theme.accent,
        "选中项左侧应有一个选中背景色空格"
    );
    let selected_last = (selected_dot..120u16)
        .find(|x| buffer[(*x, row_y)].symbol() == "启")
        .expect("未找到选中项末尾文字");
    let selected_tail = selected_last + 2;
    assert_eq!(buffer[(selected_tail, row_y)].symbol(), " ");
    assert_eq!(
        buffer[(selected_tail, row_y)].bg,
        app.theme.accent,
        "选中项右侧应有一个选中背景色空格"
    );

    let commands = app.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
    assert!(commands.is_empty(), "未开启已是最左项，← 不应触发切换");
    let commands = app.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
    assert_eq!(
        commands,
        vec![AppCommand::SetLanShare(true)],
        "→ 应请求开启局域网共享"
    );
    app.execute(AppCommand::SetLanShare(true))
        .expect("保存局域网共享");
    {
        let store = app.store.lock().expect("锁定设置");
        assert!(store.settings().lan_share);
    }
    let toast_message = app
        .toast
        .as_ref()
        .map(|toast| toast.message.clone())
        .expect("开启局域共享后应出现提示");
    assert!(
        toast_message.contains("局域共享已开启"),
        "开启提示：{toast_message}"
    );
    assert!(
        toast_message.contains("重启核心后生效"),
        "开启提示：{toast_message}"
    );
    assert!(
        !toast_message.contains("监听"),
        "开启提示不应包含监听地址：{toast_message}"
    );
    assert!(
        toast_message.contains("防火墙"),
        "开启提示应包含防火墙状态：{toast_message}"
    );
    let terminal = render_sized(&mut app, 120, 44);
    let compact_text = compact(&buffer_text(&terminal));
    assert!(
        compact_text.contains("0.0.0.0:7890"),
        "开启后监听地址应为 0.0.0.0：{compact_text}"
    );
    let commands = app.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
    assert!(commands.is_empty(), "已开启已是最右项，→ 不应触发切换");
    let commands = app.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
    assert_eq!(
        commands,
        vec![AppCommand::SetLanShare(false)],
        "← 应请求关闭局域网共享"
    );
    app.execute(AppCommand::SetLanShare(false))
        .expect("保存局域网共享");
    let toast_message = app
        .toast
        .as_ref()
        .map(|toast| toast.message.clone())
        .expect("关闭局域共享后应出现提示");
    assert!(
        toast_message.contains("局域共享已关闭"),
        "关闭提示：{toast_message}"
    );
    assert!(
        toast_message.contains("重启核心后生效"),
        "关闭提示：{toast_message}"
    );
    assert!(
        !toast_message.contains("监听"),
        "关闭提示不应包含监听地址：{toast_message}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn action_lock_rejection_does_not_advance_background_generation() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-action-generation-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("创建测试运行时");
    let lock = app.action_lock.clone();
    let guard = runtime.block_on(lock.lock());
    let generation = app.background_generation();
    assert!(matches!(
        app.execute(AppCommand::SetRefreshMinutes(60)),
        Ok(vpn_cc::app::CommandOutcome::Done)
    ));
    assert_eq!(app.background_generation(), generation);
    drop(guard);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn start_core_is_rejected_while_current_core_install_is_running() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-start-install-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let kind = core.core_kind();
    let mut app = App::new(core, store);
    app.install_tasks = vec![vpn_cc::app::InstallTask {
        target: vpn_cc::app::InstallTarget::Core(kind),
        percent: Some(42),
        speed: Some("1.0 MB/s".to_string()),
    }];
    assert!(matches!(
        app.execute(AppCommand::StartCore),
        Ok(vpn_cc::app::CommandOutcome::Done)
    ));
    assert!(app.toast.as_ref().is_some_and(
        |toast| toast.level == ToastLevel::Error && toast.message.contains("安装或更新")
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tui_proxy_port_rejects_web_and_controller_ports() {
    let dir = std::env::temp_dir().join(format!("vpn-cc-tui-port-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let store = Arc::new(Mutex::new(Store::load(None, Some(&dir)).expect("加载设置")));
    let core = MihomoCore::new(
        store.clone(),
        CoreOptions {
            core_path: None,
            controller_port: 9090,
        },
    );
    let mut app = App::new(core, store);
    for port in [paths::default_web_port(), paths::default_controller_port()] {
        assert!(matches!(
            app.execute(AppCommand::SetProxyPort(port)),
            Ok(vpn_cc::app::CommandOutcome::Done)
        ));
        assert!(app.toast.as_ref().is_some_and(|toast| {
            toast.level == ToastLevel::Error
                && (toast.message.contains("Web 端口") || toast.message.contains("控制端口"))
        }));
    }
    let _ = std::fs::remove_dir_all(&dir);
}
