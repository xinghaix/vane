//! 小米路由器（MiWiFi / XiaoQiang）系统 nginx 安全共存与诊断工具：
//! - 只读诊断：`inspect()` 递归扫描 `/etc/nginx/nginx.conf`（含 `include /etc/nginx/conf.d/*.conf`）与旧版 `/etc/sysapihttpd/`，
//!   纯 Rust 读取 `/proc/net/tcp*` 与 `/proc/<pid>` 识别 80/443 占用进程（`nginx` / `lucky` / `vane`）与 `messagingagent` 依赖。
//! - 事务安全迁移：`apply()` 拒绝符号链接、首次留存不可覆盖原始备份、在隔离临时镜像目录用 `nginx -t` 全量预检语法、
//!   原子替换并执行 `nginx -s reload` + 本机端口探活，任一步骤失败自动原子回滚原始配置并恢复重载，绝不搞挂系统 nginx。
//! - 一键无损还原：`restore()` 从原始备份或幂等标记块还原配置并校验重载。
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
#[cfg(target_os = "linux")]
use std::net::Ipv6Addr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const MARKER_BEGIN_PREFIX: &str = "# BEGIN VANE-MIWIFI-COMPAT";
const MARKER_END: &str = "# END VANE-MIWIFI-COMPAT";
const ORIG_LINE_PREFIX: &str = "# orig: ";
const REDIRECT_DROPIN_NAME: &str = "zz-vane-redirect.conf";
const MAX_CONF_BYTES: u64 = 512 * 1024;
const SAFE_CMD_PATH: &str = "/usr/sbin:/sbin:/usr/bin:/bin";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum MiwifiCompatMode {
    /// 保留 127.0.0.1:80 给米家 App / messagingagent，同时把局域网后台迁到备用端口（如 8081）；
    /// Vane 在 80 端口绑定非回环 IP（如 LAN IP / Tailscale IP / [::]）实现三方零冲突共存。
    LoopbackKeep,
    /// 将小米 nginx 的全部 80 端口监听（含 127.0.0.1:80）迁到备用端口（如 8081），
    /// 彻底释放 0.0.0.0:80 与 [::]:80 给 Vane 全栈通配监听。
    ShiftPort,
    /// 零改动原厂 80 监听，在 conf.d 注入独立 zz-vane-redirect.conf 将指定域名 308 跳转到 Vane HTTPS 端口。
    NginxRedirect,
}

impl MiwifiCompatMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "loopback-keep" | "loopback_keep" => Ok(Self::LoopbackKeep),
            "shift-port" | "shift_port" => Ok(Self::ShiftPort),
            "nginx-redirect" | "nginx_redirect" => Ok(Self::NginxRedirect),
            other => Err(format!(
                "不支持的小米兼容模式: {}（支持: loopback-keep | shift-port | nginx-redirect）",
                other
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LoopbackKeep => "loopback-keep",
            Self::ShiftPort => "shift-port",
            Self::NginxRedirect => "nginx-redirect",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct PortOccupancy {
    pub port: u16,
    pub bind_ip: String,
    pub ipv6: bool,
    pub pid: Option<u32>,
    pub process_name: String,
    pub cmdline: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct NginxListenHit {
    pub file: String,
    pub line_no: usize,
    pub raw_line: String,
    pub port: u16,
    pub ipv6: bool,
    pub is_loopback: bool,
    pub is_wildcard: bool,
    pub has_ssl: bool,
    pub has_default_server: bool,
    pub ipv6only_off: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct MiwifiCompatReport {
    pub is_miwifi: bool,
    pub xiaoqiang_version: String,
    pub nginx_bin: String,
    pub nginx_conf: String,
    pub init_script: String,
    pub discovered_conf_files: Vec<String>,
    pub nginx_listen_80: Vec<NginxListenHit>,
    pub nginx_listen_443: Vec<NginxListenHit>,
    pub nginx_other_ports: Vec<u16>,
    pub port_80_owners: Vec<PortOccupancy>,
    pub port_443_owners: Vec<PortOccupancy>,
    pub messagingagent_detected: bool,
    pub compat_applied: bool,
    pub compat_mode: String,
    pub backup_exists: bool,
    pub suggested_backup_port: u16,
    pub suggested_bind_addresses: Vec<String>,
    pub recommended_commands: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ApplyOptions {
    pub mode: MiwifiCompatMode,
    pub backup_port: u16,
    pub release_443: bool,
    pub backup_https_port: u16,
    pub redirect_domains: Vec<String>,
    pub target_https_port: u16,
    pub nginx_conf: Option<PathBuf>,
    pub nginx_bin: Option<PathBuf>,
    pub backup_dir: PathBuf,
    pub dry_run: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct FileDiffPreview {
    pub file: String,
    pub before: String,
    pub after: String,
    pub created: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct ApplyResult {
    pub mode: String,
    pub dry_run: bool,
    pub nginx_conf: String,
    pub backup_dir: String,
    pub backup_port: u16,
    pub preflight_ok: bool,
    pub reloaded: bool,
    pub probe_ok: bool,
    pub changed_files: Vec<FileDiffPreview>,
    pub warnings: Vec<String>,
    pub next_steps: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RestoreResult {
    pub restored_files: Vec<String>,
    pub removed_files: Vec<String>,
    pub reloaded: bool,
    pub warnings: Vec<String>,
}

/// 可注入测试的外部命令与探活接口（生产环境调用宿主机 nginx 二进制与 TCP 探活）
pub trait MiwifiOps {
    fn test_nginx_config(&self, nginx_bin: &Path, conf_path: &Path) -> Result<String, String>;
    fn reload_nginx(&self, nginx_bin: &Path, conf_path: &Path) -> Result<String, String>;
    fn probe_tcp_ready(&self, addrs: &[SocketAddr], timeout: Duration) -> Result<(), String>;
}

pub struct SystemMiwifiOps;

impl MiwifiOps for SystemMiwifiOps {
    fn test_nginx_config(&self, nginx_bin: &Path, conf_path: &Path) -> Result<String, String> {
        let out = Command::new(nginx_bin)
            .env("PATH", SAFE_CMD_PATH)
            .arg("-t")
            .arg("-c")
            .arg(conf_path)
            .output()
            .map_err(|e| format!("执行 {} -t 失败: {}", nginx_bin.display(), e))?;
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if out.status.success() {
            Ok(combined.trim().to_string())
        } else {
            Err(format!("nginx 语法预检失败 ({}): {}", out.status, combined.trim()))
        }
    }

    fn reload_nginx(&self, nginx_bin: &Path, conf_path: &Path) -> Result<String, String> {
        let out = Command::new(nginx_bin)
            .env("PATH", SAFE_CMD_PATH)
            .arg("-c")
            .arg(conf_path)
            .arg("-s")
            .arg("reload")
            .output()
            .map_err(|e| format!("执行 {} -s reload 失败: {}", nginx_bin.display(), e))?;
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if out.status.success() {
            Ok(combined.trim().to_string())
        } else {
            Err(format!("nginx 平滑重载失败 ({}): {}", out.status, combined.trim()))
        }
    }

    fn probe_tcp_ready(&self, addrs: &[SocketAddr], timeout: Duration) -> Result<(), String> {
        if addrs.is_empty() {
            return Ok(());
        }
        let deadline = Instant::now() + timeout;
        let mut last_err = String::new();
        while Instant::now() < deadline {
            let mut all_ok = true;
            for &addr in addrs {
                if let Err(e) = TcpStream::connect_timeout(&addr, Duration::from_millis(250)) {
                    all_ok = false;
                    last_err = format!("{} 连接失败: {}", addr, e);
                    break;
                }
            }
            if all_ok {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(120));
        }
        Err(format!("重载后本机健康探活超时: {}", last_err))
    }
}

pub fn default_backup_dir(config_path: &Path) -> PathBuf {
    let base = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("/etc/vane"));
    base.join("backups").join("miwifi-nginx")
}

pub fn detect_nginx_paths(explicit_conf: Option<&Path>, explicit_bin: Option<&Path>) -> (PathBuf, PathBuf) {
    let bin = explicit_bin
        .map(PathBuf::from)
        .or_else(|| {
            ["/usr/sbin/nginx", "/usr/sbin/sysapihttpd"]
                .iter()
                .map(PathBuf::from)
                .find(|p| p.is_file())
        })
        .unwrap_or_else(|| PathBuf::from("/usr/sbin/nginx"));

    let conf = explicit_conf
        .map(PathBuf::from)
        .or_else(|| {
            ["/etc/nginx/nginx.conf", "/etc/sysapihttpd/sysapihttpd.conf"]
                .iter()
                .map(PathBuf::from)
                .find(|p| p.is_file())
        })
        .unwrap_or_else(|| PathBuf::from("/etc/nginx/nginx.conf"));

    (bin, conf)
}

fn ensure_regular_non_symlink(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("无法读取路径元数据 {}: {}", path.display(), e))?;
    if meta.file_type().is_symlink() {
        return Err(format!("安全拦截：拒绝操作符号链接 {}", path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!("安全拦截：{} 不是普通文件", path.display()));
    }
    if meta.len() > MAX_CONF_BYTES {
        return Err(format!(
            "安全拦截：配置文件 {} 过大 ({} B > {} B)",
            path.display(),
            meta.len(),
            MAX_CONF_BYTES
        ));
    }
    Ok(())
}

fn read_regular_text(path: &Path) -> Result<String, String> {
    ensure_regular_non_symlink(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    let mut file = opts
        .open(path)
        .map_err(|e| format!("打开文件 {} 失败: {}", path.display(), e))?;
    let mut buf = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut buf)
        .map_err(|e| format!("读取文件 {} 失败: {}", path.display(), e))?;
    String::from_utf8(buf).map_err(|_| format!("文件 {} 不是有效 UTF-8 文本", path.display()))
}

fn atomic_write_regular_file(path: &Path, content: &[u8], mode: u32) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("安全拦截：拒绝写入符号链接 {}", path.display()));
        }
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("无效目标路径: {}", path.display()))?;
    fs::create_dir_all(parent).map_err(|e| format!("创建目录 {} 失败: {}", parent.display(), e))?;
    let tmp_name = format!(
        ".{}.vane.tmp.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("conf"),
        crate::config::random_nonce()
    );
    let tmp_path = parent.join(tmp_name);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true).mode(mode);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("创建临时文件 {} 失败: {}", tmp_path.display(), e))?;
    if let Err(e) = file.write_all(content).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("写入临时文件 {} 失败: {}", tmp_path.display(), e));
    }
    drop(file);
    let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode));
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("原子替换 {} 失败: {}", path.display(), e));
    }
    Ok(())
}

/// 递归发现 nginx 根配置及所有 `include` 子配置文件（限定在 `root_dir` 内，拒绝符号链接与目录穿越）
pub fn discover_nginx_conf_files(root_conf: &Path) -> Result<Vec<PathBuf>, String> {
    let root_dir = root_conf
        .parent()
        .ok_or_else(|| format!("无效 nginx 配置路径: {}", root_conf.display()))?;
    let canon_root_dir = fs::canonicalize(root_dir)
        .map_err(|e| format!("无法规范化 nginx 目录 {}: {}", root_dir.display(), e))?;
    let mut visited = BTreeSet::new();
    let mut ordered = Vec::new();
    let mut queue = std::collections::VecDeque::new();
    queue.push_back(root_conf.to_path_buf());

    while let Some(cur) = queue.pop_front() {
        if ordered.len() >= 128 {
            break;
        }
        if ensure_regular_non_symlink(&cur).is_err() {
            continue;
        }
        let Ok(canon_cur) = fs::canonicalize(&cur) else {
            continue;
        };
        if !canon_cur.starts_with(&canon_root_dir) {
            continue;
        }
        if !visited.insert(canon_cur.clone()) {
            continue;
        }
        ordered.push(cur.clone());

        let Ok(text) = read_regular_text(&cur) else {
            continue;
        };
        for raw_line in text.lines() {
            let trimmed = strip_inline_comment(raw_line).trim();
            let Some(rest) = trimmed.strip_prefix("include") else {
                continue;
            };
            if !rest.starts_with(char::is_whitespace) {
                continue;
            }
            let pattern = rest.trim().trim_end_matches(';').trim().trim_matches(['"', '\'']);
            if pattern.is_empty() || pattern.contains("..") {
                continue;
            }
            for matched in expand_include_pattern(root_dir, pattern) {
                if let Ok(canon_m) = fs::canonicalize(&matched) {
                    if canon_m.starts_with(&canon_root_dir) && !visited.contains(&canon_m) {
                        queue.push_back(matched);
                    }
                }
            }
        }
    }
    Ok(ordered)
}

fn expand_include_pattern(root_dir: &Path, pattern: &str) -> Vec<PathBuf> {
    let path = if Path::new(pattern).is_absolute() {
        PathBuf::from(pattern)
    } else {
        root_dir.join(pattern)
    };
    let s = path.to_string_lossy();
    if !s.contains('*') {
        return if path.is_file() { vec![path] } else { Vec::new() };
    }
    let Some(dir) = path.parent() else {
        return Vec::new();
    };
    let Some(file_pat) = path.file_name().and_then(|f| f.to_str()) else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            if glob_match_simple(file_pat, name) && p.is_file() {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

fn glob_match_simple(pattern: &str, text: &str) -> bool {
    if let Some((prefix, suffix)) = pattern.split_once('*') {
        text.starts_with(prefix) && text.ends_with(suffix) && text.len() >= prefix.len() + suffix.len()
    } else {
        pattern == text
    }
}

fn strip_inline_comment(line: &str) -> &str {
    line.split('#').next().unwrap_or(line)
}

#[derive(Clone, Debug)]
struct ParsedListen {
    indent: String,
    port: u16,
    ipv6: bool,
    is_loopback: bool,
    is_wildcard: bool,
    has_ssl: bool,
    has_default_server: bool,
    ipv6only_off: bool,
    extra_params: Vec<String>,
}

fn parse_listen_line(raw_line: &str) -> Option<ParsedListen> {
    let code = strip_inline_comment(raw_line);
    let trimmed = code.trim();
    if !trimmed.starts_with("listen") {
        return None;
    }
    let after_kw = trimmed.strip_prefix("listen")?;
    if !after_kw.starts_with(char::is_whitespace) {
        return None;
    }
    let stmt = after_kw.trim().strip_suffix(';')?.trim();
    let mut parts = stmt.split_whitespace();
    let addr_part = parts.next()?;
    let extra_params: Vec<String> = parts.map(str::to_string).collect();

    let (ipv6, is_loopback, is_wildcard, port) = if let Some(rest) = addr_part.strip_prefix('[') {
        let (ip_s, port_s) = rest.split_once("]:")?;
        let port: u16 = port_s.parse().ok()?;
        let is_wild = ip_s == "::";
        let is_lo = ip_s == "::1";
        (true, is_lo, is_wild, port)
    } else if let Some((host_s, port_s)) = addr_part.rsplit_once(':') {
        let port: u16 = port_s.parse().ok()?;
        let is_wild = host_s == "*" || host_s == "0.0.0.0";
        let is_lo = host_s == "127.0.0.1" || host_s.eq_ignore_ascii_case("localhost");
        (false, is_lo, is_wild, port)
    } else if let Ok(port) = addr_part.parse::<u16>() {
        (false, false, true, port)
    } else {
        return None;
    };

    let has_ssl = extra_params.iter().any(|p| p.eq_ignore_ascii_case("ssl"));
    let has_default_server = extra_params
        .iter()
        .any(|p| p.eq_ignore_ascii_case("default_server") || p.eq_ignore_ascii_case("default"));
    let ipv6only_off = extra_params
        .iter()
        .any(|p| p.eq_ignore_ascii_case("ipv6only=off"));
    let indent_len = raw_line.len() - raw_line.trim_start().len();
    let indent = raw_line[..indent_len].to_string();

    Some(ParsedListen {
        indent,
        port,
        ipv6,
        is_loopback,
        is_wildcard,
        has_ssl,
        has_default_server,
        ipv6only_off,
        extra_params,
    })
}

/// 将被 `# BEGIN VANE-MIWIFI-COMPAT ... # END VANE-MIWIFI-COMPAT` 包装过的块无损还原为原始行，保证反复 apply 幂等
pub fn unwrap_compat_blocks(content: &str) -> (String, bool, String) {
    let mut out = Vec::new();
    let mut lines = content.lines().peekable();
    let mut found = false;
    let mut detected_mode = String::new();

    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        if trimmed.starts_with(MARKER_BEGIN_PREFIX) {
            found = true;
            if let Some(m) = trimmed.split_whitespace().find_map(|tok| tok.strip_prefix("mode=")) {
                detected_mode = m.to_string();
            }
            let mut orig_lines = Vec::new();
            for inner in lines.by_ref() {
                let it = inner.trim();
                if it == MARKER_END {
                    break;
                }
                if let Some(orig) = it.strip_prefix(ORIG_LINE_PREFIX) {
                    let indent_len = inner.len() - inner.trim_start().len();
                    orig_lines.push(format!("{}{}", &inner[..indent_len], orig));
                }
            }
            out.extend(orig_lines);
        } else {
            out.push(line.to_string());
        }
    }

    let mut joined = out.join("\n");
    if content.ends_with('\n') && !joined.ends_with('\n') {
        joined.push('\n');
    }
    (joined, found, detected_mode)
}

fn filter_params(params: &[String], drop_ipv6only: bool) -> String {
    let kept: Vec<&str> = params
        .iter()
        .map(String::as_str)
        .filter(|p| {
            if drop_ipv6only && p.to_ascii_lowercase().starts_with("ipv6only=") {
                return false;
            }
            true
        })
        .collect();
    if kept.is_empty() {
        String::new()
    } else {
        format!(" {}", kept.join(" "))
    }
}

/// 按目标兼容模式改写单个 nginx 配置文件中的 80（及可选 443）监听行；完全幂等且保留原始行注释
pub fn rewrite_nginx_conf_content(
    content: &str,
    mode: MiwifiCompatMode,
    backup_port: u16,
    release_443: bool,
    backup_https_port: u16,
) -> (String, usize) {
    let (clean, _, _) = unwrap_compat_blocks(content);
    let mut out = Vec::new();
    let mut changes = 0usize;

    // 追踪同一文件内已生成的备用监听，防止 ipv6only=off 拆分后与相邻 listen 80 产生重复端口
    let mut emitted_v4_loopback_80 = false;
    let mut emitted_v4_backup_http = false;
    let mut emitted_v6_backup_http = false;
    let mut emitted_v4_backup_https = false;
    let mut emitted_v6_backup_https = false;

    // 预扫描文件是否已有显式 listen 80（用于决定 ipv6only=off 拆分时是否需要额外补 IPv4 行）
    let has_explicit_v4_80 = clean.lines().any(|l| {
        parse_listen_line(l).is_some_and(|p| p.port == 80 && !p.ipv6 && !p.is_loopback)
    });

    for line in clean.lines() {
        // 遇到新的 server 块时重置块内去重标志
        let trimmed = strip_inline_comment(line).trim();
        if trimmed.starts_with("server") && trimmed.contains('{') {
            emitted_v4_loopback_80 = false;
            emitted_v4_backup_http = false;
            emitted_v6_backup_http = false;
            emitted_v4_backup_https = false;
            emitted_v6_backup_https = false;
        }

        let Some(parsed) = parse_listen_line(line) else {
            out.push(line.to_string());
            continue;
        };

        if parsed.port == 80 {
            let ind = &parsed.indent;
            match mode {
                MiwifiCompatMode::LoopbackKeep => {
                    if parsed.is_loopback {
                        if !parsed.ipv6 {
                            emitted_v4_loopback_80 = true;
                        }
                        out.push(line.to_string());
                        continue;
                    }
                    let mut block = Vec::new();
                    block.push(format!(
                        "{}{} mode={} backup_port={}",
                        ind,
                        MARKER_BEGIN_PREFIX,
                        mode.as_str(),
                        backup_port
                    ));
                    block.push(format!("{}{}{}", ind, ORIG_LINE_PREFIX, line.trim()));
                    if !parsed.ipv6 {
                        let opts = filter_params(&parsed.extra_params, true);
                        if !emitted_v4_loopback_80 {
                            let loop_opts = if parsed.has_default_server {
                                " default_server"
                            } else {
                                ""
                            };
                            block.push(format!("{}listen 127.0.0.1:80{};", ind, loop_opts));
                            emitted_v4_loopback_80 = true;
                        }
                        if !emitted_v4_backup_http {
                            block.push(format!("{}listen {}{};", ind, backup_port, opts));
                            emitted_v4_backup_http = true;
                        }
                    } else {
                        let v6_opts = filter_params(&parsed.extra_params, true);
                        if parsed.ipv6only_off && !has_explicit_v4_80 {
                            if !emitted_v4_loopback_80 {
                                let loop_opts = if parsed.has_default_server {
                                    " default_server"
                                } else {
                                    ""
                                };
                                block.push(format!("{}listen 127.0.0.1:80{};", ind, loop_opts));
                                emitted_v4_loopback_80 = true;
                            }
                            if !emitted_v4_backup_http {
                                block.push(format!("{}listen {}{};", ind, backup_port, v6_opts));
                                emitted_v4_backup_http = true;
                            }
                        }
                        if !emitted_v6_backup_http {
                            block.push(format!("{}listen [::]:{}{};", ind, backup_port, v6_opts));
                            emitted_v6_backup_http = true;
                        }
                    }
                    block.push(format!("{}{}", ind, MARKER_END));
                    out.extend(block);
                    changes += 1;
                    continue;
                }
                MiwifiCompatMode::ShiftPort => {
                    let mut block = Vec::new();
                    block.push(format!(
                        "{}{} mode={} backup_port={}",
                        ind,
                        MARKER_BEGIN_PREFIX,
                        mode.as_str(),
                        backup_port
                    ));
                    block.push(format!("{}{}{}", ind, ORIG_LINE_PREFIX, line.trim()));
                    let opts = filter_params(&parsed.extra_params, parsed.ipv6only_off);
                    if !parsed.ipv6 {
                        if parsed.is_loopback {
                            block.push(format!("{}listen 127.0.0.1:{}{};", ind, backup_port, opts));
                        } else if !emitted_v4_backup_http {
                            block.push(format!("{}listen {}{};", ind, backup_port, opts));
                            emitted_v4_backup_http = true;
                        }
                    } else if parsed.is_loopback {
                        block.push(format!("{}listen [::1]:{}{};", ind, backup_port, opts));
                    } else {
                        if parsed.ipv6only_off && !has_explicit_v4_80 && !emitted_v4_backup_http {
                            block.push(format!("{}listen {}{};", ind, backup_port, opts));
                            emitted_v4_backup_http = true;
                        }
                        if !emitted_v6_backup_http {
                            block.push(format!("{}listen [::]:{}{};", ind, backup_port, opts));
                            emitted_v6_backup_http = true;
                        }
                    }
                    block.push(format!("{}{}", ind, MARKER_END));
                    out.extend(block);
                    changes += 1;
                    continue;
                }
                MiwifiCompatMode::NginxRedirect => {
                    out.push(line.to_string());
                    continue;
                }
            }
        }

        if release_443 && parsed.port == 443 && mode != MiwifiCompatMode::NginxRedirect {
            let ind = &parsed.indent;
            let mut block = Vec::new();
            block.push(format!(
                "{}{} mode={} backup_https_port={}",
                ind,
                MARKER_BEGIN_PREFIX,
                mode.as_str(),
                backup_https_port
            ));
            block.push(format!("{}{}{}", ind, ORIG_LINE_PREFIX, line.trim()));
            let opts = filter_params(&parsed.extra_params, parsed.ipv6only_off);
            if !parsed.ipv6 {
                if !emitted_v4_backup_https {
                    block.push(format!("{}listen {}{};", ind, backup_https_port, opts));
                    emitted_v4_backup_https = true;
                }
            } else if !emitted_v6_backup_https {
                block.push(format!("{}listen [::]:{}{};", ind, backup_https_port, opts));
                emitted_v6_backup_https = true;
            }
            block.push(format!("{}{}", ind, MARKER_END));
            out.extend(block);
            changes += 1;
            continue;
        }

        out.push(line.to_string());
    }

    let mut joined = out.join("\n");
    if clean.ends_with('\n') && !joined.ends_with('\n') {
        joined.push('\n');
    }
    (joined, changes)
}

pub fn render_nginx_redirect_dropin(domains: &[String], target_https_port: u16) -> Result<String, String> {
    if domains.is_empty() {
        return Err("nginx-redirect 模式至少需要通过 --domains 指定一个合法域名".into());
    }
    let mut clean_domains = Vec::new();
    for d in domains {
        let trimmed = d.trim();
        if trimmed.is_empty() {
            continue;
        }
        crate::config::validate_domain(trimmed)?;
        clean_domains.push(trimmed.to_string());
    }
    if clean_domains.is_empty() {
        return Err("未提供有效域名".into());
    }
    let target = if target_https_port == 443 {
        "https://$host$request_uri".to_string()
    } else {
        format!("https://$host:{}$request_uri", target_https_port)
    };
    let server_names = clean_domains.join(" ");
    Ok(format!(
        "{} mode=nginx-redirect target_https_port={}\n\
         # 由 Vane 自动生成：仅将指定域名 80 端口请求 308 跳转至 Vane HTTPS，不影响小米路由后台\n\
         server {{\n\
             listen 80;\n\
             listen [::]:80;\n\
             server_name {};\n\
             return 308 {};\n\
         }}\n\
         {}\n",
        MARKER_BEGIN_PREFIX, target_https_port, server_names, target, MARKER_END
    ))
}

/// 纯 Rust 解析 Linux `/proc/net/tcp` & `/proc/net/tcp6` + `/proc/<pid>` 获取 80/443 占用进程
pub fn scan_listening_ports(ports: &[u16]) -> (Vec<PortOccupancy>, bool) {
    #[cfg(target_os = "linux")]
    {
        scan_listening_ports_linux(ports)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ports;
        (Vec::new(), false)
    }
}

#[cfg(target_os = "linux")]
fn scan_listening_ports_linux(ports: &[u16]) -> (Vec<PortOccupancy>, bool) {
    let mut entries = Vec::new();
    let mut inode_set = BTreeSet::new();

    for (path, ipv6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            // 0A == TCP_LISTEN
            if cols[3] != "0A" {
                continue;
            }
            let Some((hex_ip, hex_port)) = cols[1].split_once(':') else {
                continue;
            };
            let Ok(port) = u16::from_str_radix(hex_port, 16) else {
                continue;
            };
            if !ports.contains(&port) {
                continue;
            }
            let bind_ip = decode_proc_hex_ip(hex_ip, ipv6).unwrap_or_else(|| hex_ip.to_string());
            let inode = cols[9].to_string();
            inode_set.insert(inode.clone());
            entries.push((port, bind_ip, ipv6, inode));
        }
    }

    let mut inode_to_proc: BTreeMap<String, (u32, String, String)> = BTreeMap::new();
    let mut messagingagent_detected = false;

    if let Ok(proc_dir) = fs::read_dir("/proc") {
        for ent in proc_dir.flatten() {
            let Some(name) = ent.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let Ok(pid) = name.parse::<u32>() else {
                continue;
            };
            let pdir = ent.path();
            let comm = fs::read_to_string(pdir.join("comm"))
                .unwrap_or_default()
                .trim()
                .to_string();
            let cmdline = fs::read(pdir.join("cmdline"))
                .map(|raw| {
                    raw.split(|&b| b == 0)
                        .filter(|s| !s.is_empty())
                        .map(|s| String::from_utf8_lossy(s).into_owned())
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            if comm.contains("messagingagen") || cmdline.contains("messagingagent") {
                messagingagent_detected = true;
            }
            if inode_set.is_empty() {
                continue;
            }
            let Ok(fds) = fs::read_dir(pdir.join("fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                let Ok(target) = fs::read_link(fd.path()) else {
                    continue;
                };
                let t = target.to_string_lossy();
                if let Some(ino) = t.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')) {
                    if inode_set.contains(ino) {
                        inode_to_proc
                            .entry(ino.to_string())
                            .or_insert_with(|| (pid, comm.clone(), cmdline.clone()));
                    }
                }
            }
        }
    }

    let out = entries
        .into_iter()
        .map(|(port, bind_ip, ipv6, inode)| {
            let (pid, process_name, cmdline) = inode_to_proc
                .get(&inode)
                .cloned()
                .map(|(p, c, cmd)| (Some(p), c, cmd))
                .unwrap_or((None, "unknown".to_string(), String::new()));
            PortOccupancy {
                port,
                bind_ip,
                ipv6,
                pid,
                process_name,
                cmdline,
            }
        })
        .collect();

    (out, messagingagent_detected)
}

#[cfg(target_os = "linux")]
fn decode_proc_hex_ip(hex: &str, ipv6: bool) -> Option<String> {
    if !ipv6 {
        let v = u32::from_str_radix(hex, 16).ok()?;
        let bytes = v.to_ne_bytes();
        Some(Ipv4Addr::from(bytes).to_string())
    } else if hex.len() == 32 {
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let chunk = u32::from_str_radix(&hex[i * 8..(i + 1) * 8], 16).ok()?;
            let ne = chunk.to_ne_bytes();
            bytes[i * 4..i * 4 + 4].copy_from_slice(&ne);
        }
        Some(Ipv6Addr::from(bytes).to_string())
    } else {
        None
    }
}

fn pick_suggested_backup_port(used_ports: &BTreeSet<u16>) -> u16 {
    for p in [8081, 8082, 8088, 8880, 18080, 18081] {
        if !used_ports.contains(&p) {
            return p;
        }
    }
    18088
}

fn collect_suggested_vane_bind_addresses() -> Vec<String> {
    let mut out = Vec::new();
    let ifaces = crate::daemon::netlink_ip::list_interface_addresses();
    // 优先把局域网 (br-lan) 和 Tailscale (tailscale0) 的非回环 IPv4 列出来，再附上 IPv6 通配 ::
    for preferred in ["br-lan", "tailscale0", "lan"] {
        if let Some(entry) = ifaces.get(preferred) {
            for v4 in &entry.ipv4 {
                if !v4.is_loopback() && !v4.is_unspecified() && !v4.is_link_local() {
                    let s = v4.to_string();
                    if !out.contains(&s) {
                        out.push(s);
                    }
                }
            }
        }
    }
    if !out.is_empty() {
        out.push("::".to_string());
    }
    out
}

pub fn inspect_miwifi(
    explicit_conf: Option<&Path>,
    explicit_bin: Option<&Path>,
    backup_dir: &Path,
) -> MiwifiCompatReport {
    let (nginx_bin, nginx_conf) = detect_nginx_paths(explicit_conf, explicit_bin);
    let xq_ver = fs::read_to_string("/etc/xiaoqiang_version")
        .map(|s| s.lines().take(3).collect::<Vec<_>>().join(" | "))
        .unwrap_or_default();
    let init_script = ["/etc/init.d/nginx", "/etc/init.d/sysapihttpd"]
        .iter()
        .find(|p| Path::new(p).exists())
        .copied()
        .unwrap_or("")
        .to_string();
    let is_miwifi = !xq_ver.is_empty()
        || Path::new("/etc/nginx/miwifi-webinitrd.conf").exists()
        || Path::new("/etc/sysapihttpd/sysapihttpd.conf").exists()
        || Path::new("/usr/share/xiaoqiang").exists();

    let (all_owners, messagingagent_detected) = scan_listening_ports(&[80, 443]);
    let port_80_owners: Vec<PortOccupancy> = all_owners.iter().filter(|o| o.port == 80).cloned().collect();
    let port_443_owners: Vec<PortOccupancy> = all_owners.iter().filter(|o| o.port == 443).cloned().collect();

    let mut discovered_conf_files = Vec::new();
    let mut nginx_listen_80 = Vec::new();
    let mut nginx_listen_443 = Vec::new();
    let mut used_ports = BTreeSet::new();
    let mut compat_applied = false;
    let mut compat_mode = String::new();
    let mut warnings = Vec::new();

    if nginx_conf.is_file() {
        match discover_nginx_conf_files(&nginx_conf) {
            Ok(files) => {
                for f in &files {
                    discovered_conf_files.push(f.display().to_string());
                    let Ok(text) = read_regular_text(f) else {
                        continue;
                    };
                    let (_, has_marker, mode) = unwrap_compat_blocks(&text);
                    if has_marker {
                        compat_applied = true;
                        if !mode.is_empty() {
                            compat_mode = mode;
                        }
                    }
                    for (idx, line) in text.lines().enumerate() {
                        if let Some(p) = parse_listen_line(line) {
                            used_ports.insert(p.port);
                            let hit = NginxListenHit {
                                file: f.display().to_string(),
                                line_no: idx + 1,
                                raw_line: line.trim().to_string(),
                                port: p.port,
                                ipv6: p.ipv6,
                                is_loopback: p.is_loopback,
                                is_wildcard: p.is_wildcard,
                                has_ssl: p.has_ssl,
                                has_default_server: p.has_default_server,
                                ipv6only_off: p.ipv6only_off,
                            };
                            if p.port == 80 {
                                nginx_listen_80.push(hit);
                            } else if p.port == 443 {
                                nginx_listen_443.push(hit);
                            }
                        }
                    }
                }
            }
            Err(e) => warnings.push(format!("扫描 nginx 配置失败: {}", e)),
        }
    }

    let suggested_backup_port = pick_suggested_backup_port(&used_ports);
    let nginx_other_ports: Vec<u16> = used_ports
        .iter()
        .copied()
        .filter(|&p| p != 80 && p != 443)
        .collect();
    let backup_exists = backup_dir.join("manifest.json").is_file();
    let suggested_bind_addresses = collect_suggested_vane_bind_addresses();

    if port_443_owners.iter().any(|o| o.process_name.contains("lucky") || o.cmdline.contains("lucky")) {
        warnings.push("检测到 443 端口当前由 lucky 占用，迁移至 Vane 前请先在 lucky 中停用或修改 443 监听。".into());
    }
    if messagingagent_detected {
        warnings.push(
            "检测到小米 messagingagent 正在运行（米家/小米路由 App 依赖本机 127.0.0.1:80），强烈推荐使用 loopback-keep 模式避免破坏 App 通信。".into(),
        );
    }

    let mut recommended_commands = Vec::new();
    if nginx_listen_80.iter().any(|h| !h.is_loopback) {
        recommended_commands.push(format!(
            "vane compat miwifi apply --mode loopback-keep --backup-port {} --dry-run",
            suggested_backup_port
        ));
        recommended_commands.push(format!(
            "vane compat miwifi apply --mode loopback-keep --backup-port {}",
            suggested_backup_port
        ));
    }
    if backup_exists || compat_applied {
        recommended_commands.push("vane compat miwifi restore".into());
    }

    MiwifiCompatReport {
        is_miwifi,
        xiaoqiang_version: xq_ver,
        nginx_bin: nginx_bin.display().to_string(),
        nginx_conf: nginx_conf.display().to_string(),
        init_script,
        discovered_conf_files,
        nginx_listen_80,
        nginx_listen_443,
        nginx_other_ports,
        port_80_owners,
        port_443_owners,
        messagingagent_detected,
        compat_applied,
        compat_mode,
        backup_exists,
        suggested_backup_port,
        suggested_bind_addresses,
        recommended_commands,
        warnings,
    }
}

#[derive(Clone, Debug, Serialize, serde::Deserialize)]
struct BackupManifest {
    nginx_conf: String,
    mode: String,
    backup_port: u16,
    created_at_unix: u64,
    files: Vec<BackupFileEntry>,
    created_dropins: Vec<String>,
}

#[derive(Clone, Debug, Serialize, serde::Deserialize)]
struct BackupFileEntry {
    original_path: String,
    backup_filename: String,
}

fn stage_nginx_tree_and_test(
    ops: &dyn MiwifiOps,
    nginx_bin: &Path,
    root_conf: &Path,
    overrides: &BTreeMap<PathBuf, String>,
) -> Result<String, String> {
    let root_dir = root_conf
        .parent()
        .ok_or_else(|| format!("无效 nginx 配置路径: {}", root_conf.display()))?;
    let canon_root_dir = fs::canonicalize(root_dir)
        .map_err(|e| format!("无法规范化 nginx 目录 {}: {}", root_dir.display(), e))?;
    let stage_dir = std::env::temp_dir().join(format!("vane-miwifi-stage-{}", crate::config::random_nonce()));
    fs::create_dir_all(&stage_dir).map_err(|e| format!("创建暂存目录失败: {}", e))?;
    let _ = fs::set_permissions(&stage_dir, fs::Permissions::from_mode(0o700));

    let res = (|| {
        copy_dir_tree_safe(&canon_root_dir, &stage_dir, 0)?;
        for (orig_path, content) in overrides {
            let rel = relative_under_root(orig_path, root_dir, &canon_root_dir)?;
            let dest = stage_dir.join(rel);
            if let Some(p) = dest.parent() {
                fs::create_dir_all(p).map_err(|e| format!("创建暂存子目录失败: {}", e))?;
            }
            fs::write(&dest, content.as_bytes()).map_err(|e| format!("写入暂存配置失败: {}", e))?;
        }
        // 将暂存副本中对原 nginx 目录的绝对 include 路径改写到 stage_dir，确保 nginx -t 校验的是改写后的完整配置树
        let orig_prefix = format!("{}/", root_dir.to_string_lossy().trim_end_matches('/'));
        let canon_prefix = format!("{}/", canon_root_dir.to_string_lossy().trim_end_matches('/'));
        let stage_prefix = format!("{}/", stage_dir.to_string_lossy().trim_end_matches('/'));
        rewrite_stage_includes(&stage_dir, &orig_prefix, &canon_prefix, &stage_prefix, 0)?;

        let root_file_name = root_conf
            .file_name()
            .ok_or_else(|| "无效 nginx 根配置文件名".to_string())?;
        let staged_root = stage_dir.join(root_file_name);
        ops.test_nginx_config(nginx_bin, &staged_root)
    })();

    let _ = fs::remove_dir_all(&stage_dir);
    res
}

fn relative_under_root(path: &Path, root_dir: &Path, canon_root_dir: &Path) -> Result<PathBuf, String> {
    if let Ok(rel) = path.strip_prefix(root_dir) {
        return Ok(rel.to_path_buf());
    }
    if let Ok(rel) = path.strip_prefix(canon_root_dir) {
        return Ok(rel.to_path_buf());
    }
    if let Ok(canon) = fs::canonicalize(path) {
        if let Ok(rel) = canon.strip_prefix(canon_root_dir) {
            return Ok(rel.to_path_buf());
        }
    }
    Err(format!(
        "安全拦截：路径 {} 不在 nginx 配置目录 {} 之下",
        path.display(),
        root_dir.display()
    ))
}

fn copy_dir_tree_safe(src: &Path, dst: &Path, depth: usize) -> Result<(), String> {
    if depth > 6 {
        return Ok(());
    }
    for ent in fs::read_dir(src).map_err(|e| format!("读取目录 {} 失败: {}", src.display(), e))? {
        let ent = ent.map_err(|e| format!("枚举目录项失败: {}", e))?;
        let sp = ent.path();
        let Ok(meta) = fs::symlink_metadata(&sp) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let dp = dst.join(ent.file_name());
        if meta.is_dir() {
            fs::create_dir_all(&dp).map_err(|e| format!("创建目录 {} 失败: {}", dp.display(), e))?;
            copy_dir_tree_safe(&sp, &dp, depth + 1)?;
        } else if meta.is_file() && meta.len() <= MAX_CONF_BYTES {
            fs::copy(&sp, &dp).map_err(|e| format!("复制文件 {} 失败: {}", sp.display(), e))?;
        }
    }
    Ok(())
}

fn rewrite_stage_includes(
    dir: &Path,
    orig_prefix: &str,
    canon_prefix: &str,
    stage_prefix: &str,
    depth: usize,
) -> Result<(), String> {
    if depth > 6 {
        return Ok(());
    }
    for ent in fs::read_dir(dir).map_err(|e| format!("读取暂存目录失败: {}", e))? {
        let ent = ent.map_err(|e| format!("枚举暂存项失败: {}", e))?;
        let p = ent.path();
        if p.is_dir() {
            rewrite_stage_includes(&p, orig_prefix, canon_prefix, stage_prefix, depth + 1)?;
        } else if p.extension().and_then(|s| s.to_str()) == Some("conf") {
            if let Ok(text) = fs::read_to_string(&p) {
                let mut changed = false;
                let mut out_lines = Vec::new();
                for line in text.lines() {
                    let trimmed = line.trim_start();
                    if trimmed.starts_with("include")
                        && trimmed
                            .strip_prefix("include")
                            .is_some_and(|r| r.starts_with(char::is_whitespace))
                    {
                        let replaced = line
                            .replace(orig_prefix, stage_prefix)
                            .replace(canon_prefix, stage_prefix);
                        if replaced != line {
                            changed = true;
                        }
                        out_lines.push(replaced);
                    } else {
                        out_lines.push(line.to_string());
                    }
                }
                if changed {
                    let mut body = out_lines.join("\n");
                    if text.ends_with('\n') {
                        body.push('\n');
                    }
                    let _ = fs::write(&p, body);
                }
            }
        }
    }
    Ok(())
}

pub fn apply_miwifi_compat(opts: &ApplyOptions, ops: &dyn MiwifiOps) -> Result<ApplyResult, String> {
    if opts.backup_port == 0 || opts.backup_port == 80 || opts.backup_port == 443 {
        return Err(format!("备用管理端口非法: {}（不能为 0 / 80 / 443）", opts.backup_port));
    }
    if opts.release_443 && (opts.backup_https_port == 0 || opts.backup_https_port == 80 || opts.backup_https_port == 443)
    {
        return Err(format!(
            "备用 HTTPS 端口非法: {}（不能为 0 / 80 / 443）",
            opts.backup_https_port
        ));
    }

    let (nginx_bin, nginx_conf) = detect_nginx_paths(opts.nginx_conf.as_deref(), opts.nginx_bin.as_deref());
    ensure_regular_non_symlink(&nginx_conf)?;
    let root_dir = nginx_conf
        .parent()
        .ok_or_else(|| format!("无效 nginx 配置路径: {}", nginx_conf.display()))?;

    let conf_files = discover_nginx_conf_files(&nginx_conf)?;
    // 校验备用端口不与 nginx 已有其他端口（如小米常见的 8080 / 8099）冲突
    let mut existing_other_ports = BTreeSet::new();
    for f in &conf_files {
        if let Ok(text) = read_regular_text(f) {
            let (unwrapped, _, _) = unwrap_compat_blocks(&text);
            for line in unwrapped.lines() {
                if let Some(p) = parse_listen_line(line) {
                    if p.port != 80 && p.port != 443 {
                        existing_other_ports.insert(p.port);
                    }
                }
            }
        }
    }
    if opts.mode != MiwifiCompatMode::NginxRedirect && existing_other_ports.contains(&opts.backup_port) {
        let suggested = pick_suggested_backup_port(&existing_other_ports);
        return Err(format!(
            "备用端口 {} 已被小米 nginx 其他服务占用，请改用空闲端口（如 --backup-port {}）",
            opts.backup_port, suggested
        ));
    }
    if opts.release_443 && existing_other_ports.contains(&opts.backup_https_port) {
        return Err(format!(
            "备用 HTTPS 端口 {} 已被小米 nginx 其他服务占用，请更换 --backup-https-port",
            opts.backup_https_port
        ));
    }

    let mut overrides: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut prev_contents: BTreeMap<PathBuf, Option<String>> = BTreeMap::new();
    let mut diffs: Vec<FileDiffPreview> = Vec::new();
    let mut created_dropins: Vec<PathBuf> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    match opts.mode {
        MiwifiCompatMode::LoopbackKeep | MiwifiCompatMode::ShiftPort => {
            for f in &conf_files {
                // 不改写我们自己生成的跳转 dropin
                if f.file_name().and_then(|s| s.to_str()) == Some(REDIRECT_DROPIN_NAME) {
                    continue;
                }
                let before = read_regular_text(f)?;
                let (after, cnt) = rewrite_nginx_conf_content(
                    &before,
                    opts.mode,
                    opts.backup_port,
                    opts.release_443,
                    opts.backup_https_port,
                );
                if cnt > 0 && after != before {
                    prev_contents.insert(f.clone(), Some(before.clone()));
                    overrides.insert(f.clone(), after.clone());
                    diffs.push(FileDiffPreview {
                        file: f.display().to_string(),
                        before,
                        after,
                        created: false,
                    });
                }
            }
            if overrides.is_empty() {
                return Err("未在 nginx 配置树中发现需要修改的 80 端口监听（可能已处于目标模式或使用非标准路径）".into());
            }
        }
        MiwifiCompatMode::NginxRedirect => {
            let conf_d = root_dir.join("conf.d");
            if !conf_d.is_dir() {
                return Err(format!(
                    "未检测到 {} 目录，当前 nginx 配置不支持 conf.d 独立跳转文件模式",
                    conf_d.display()
                ));
            }
            let dropin = conf_d.join(REDIRECT_DROPIN_NAME);
            let before = if dropin.exists() {
                ensure_regular_non_symlink(&dropin)?;
                Some(read_regular_text(&dropin)?)
            } else {
                None
            };
            let after = render_nginx_redirect_dropin(&opts.redirect_domains, opts.target_https_port)?;
            prev_contents.insert(dropin.clone(), before.clone());
            overrides.insert(dropin.clone(), after.clone());
            if before.is_none() {
                created_dropins.push(dropin.clone());
            }
            diffs.push(FileDiffPreview {
                file: dropin.display().to_string(),
                before: before.unwrap_or_default(),
                after,
                created: created_dropins.contains(&dropin),
            });
        }
    }

    // 铁律 1：在隔离临时镜像目录中执行完整 `nginx -t` 预检，未通过前绝不碰真实 `/etc/nginx/`
    stage_nginx_tree_and_test(ops, &nginx_bin, &nginx_conf, &overrides)?;

    if opts.dry_run {
        return Ok(ApplyResult {
            mode: opts.mode.as_str().into(),
            dry_run: true,
            nginx_conf: nginx_conf.display().to_string(),
            backup_dir: opts.backup_dir.display().to_string(),
            backup_port: opts.backup_port,
            preflight_ok: true,
            reloaded: false,
            probe_ok: false,
            changed_files: diffs,
            warnings,
            next_steps: vec![
                "预检 (nginx -t) 通过！移除 --dry-run 即可事务化落盘并平滑重载。".into(),
            ],
        });
    }

    // 铁律 2：首次修改留存不可覆盖原始备份（manifest + .orig），支持随时无损 restore
    persist_pristine_backup(
        &opts.backup_dir,
        &nginx_conf,
        opts.mode,
        opts.backup_port,
        &prev_contents,
        &created_dropins,
    )?;

    // 铁律 3：原子替换目标配置；随后 live nginx -t + reload + 本机健康探活；任一步骤失败自动原子回滚！
    let write_and_reload = (|| -> Result<(), String> {
        for (path, content) in &overrides {
            atomic_write_regular_file(path, content.as_bytes(), 0o644)?;
        }
        ops.test_nginx_config(&nginx_bin, &nginx_conf)?;
        ops.reload_nginx(&nginx_bin, &nginx_conf)?;

        let mut probe_addrs = Vec::new();
        match opts.mode {
            MiwifiCompatMode::LoopbackKeep => {
                probe_addrs.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80));
                probe_addrs.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), opts.backup_port));
            }
            MiwifiCompatMode::ShiftPort => {
                probe_addrs.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), opts.backup_port));
            }
            MiwifiCompatMode::NginxRedirect => {
                probe_addrs.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80));
            }
        }
        ops.probe_tcp_ready(&probe_addrs, Duration::from_secs(3))?;
        Ok(())
    })();

    if let Err(err) = write_and_reload {
        // 自动原子回滚所有已改动文件并重新 reload，保证绝不把系统 nginx 搞挂！
        let mut rollback_errs = Vec::new();
        for (path, prev) in &prev_contents {
            match prev {
                Some(old_text) => {
                    if let Err(re) = atomic_write_regular_file(path, old_text.as_bytes(), 0o644) {
                        rollback_errs.push(re);
                    }
                }
                None => {
                    if path.exists() {
                        if let Err(re) = fs::remove_file(path) {
                            rollback_errs.push(format!("删除新建文件 {} 失败: {}", path.display(), re));
                        }
                    }
                }
            }
        }
        let reload_res = ops.reload_nginx(&nginx_bin, &nginx_conf);
        let rb_note = if rollback_errs.is_empty() && reload_res.is_ok() {
            "已自动原子回滚全部配置并恢复系统 nginx 正常运行"
        } else {
            "自动回滚过程中出现部分告警，请立即检查原始备份"
        };
        return Err(format!("{}（{}）", err, rb_note));
    }

    let mut next_steps = Vec::new();
    match opts.mode {
        MiwifiCompatMode::LoopbackKeep => {
            next_steps.push(format!(
                "小米路由器后台已迁移至 http://<路由器LAN_IP>:{}，米家 App (127.0.0.1:80) 保持正常。",
                opts.backup_port
            ));
            let suggested = collect_suggested_vane_bind_addresses();
            if !suggested.is_empty() {
                next_steps.push(format!(
                    "在 Vane 443 监听器中设置 http_redirect_port = 80，并将 bind_addresses 设为 {:?}（或 bind_interface = \"br-lan\"）即可零冲突监听 80。",
                    suggested
                ));
            } else {
                next_steps.push(
                    "在 Vane 中为 80 端口（或 443 监听器的伴生 http_redirect_port = 80）配置非回环 bind_addresses（如局域网 IP、Tailscale IP、::）即可与 127.0.0.1:80 共存。".into(),
                );
            }
        }
        MiwifiCompatMode::ShiftPort => {
            warnings.push("shift-port 模式已释放 127.0.0.1:80，米家 App 远程管理路由器功能可能受影响；随时可用 vane compat miwifi restore 还原。".into());
            next_steps.push(format!(
                "小米路由器后台已迁移至 http://<路由器LAN_IP>:{}；Vane 现在可直接双栈全网卡监听 80 与 443。",
                opts.backup_port
            ));
        }
        MiwifiCompatMode::NginxRedirect => {
            next_steps.push(format!(
                "已为指定域名配置 80 -> HTTPS :{} 308 跳转，小米原厂 80 监听零改动；在 Vane 中监听 {} 即可。",
                opts.target_https_port, opts.target_https_port
            ));
        }
    }

    Ok(ApplyResult {
        mode: opts.mode.as_str().into(),
        dry_run: false,
        nginx_conf: nginx_conf.display().to_string(),
        backup_dir: opts.backup_dir.display().to_string(),
        backup_port: opts.backup_port,
        preflight_ok: true,
        reloaded: true,
        probe_ok: true,
        changed_files: diffs,
        warnings,
        next_steps,
    })
}

fn persist_pristine_backup(
    backup_dir: &Path,
    nginx_conf: &Path,
    mode: MiwifiCompatMode,
    backup_port: u16,
    prev_contents: &BTreeMap<PathBuf, Option<String>>,
    created_dropins: &[PathBuf],
) -> Result<(), String> {
    fs::create_dir_all(backup_dir)
        .map_err(|e| format!("创建备份目录 {} 失败: {}", backup_dir.display(), e))?;
    let _ = fs::set_permissions(backup_dir, fs::Permissions::from_mode(0o700));
    let manifest_path = backup_dir.join("manifest.json");

    let mut manifest = if manifest_path.is_file() {
        let raw = read_regular_text(&manifest_path)?;
        serde_json::from_str::<BackupManifest>(&raw).unwrap_or(BackupManifest {
            nginx_conf: nginx_conf.display().to_string(),
            mode: mode.as_str().into(),
            backup_port,
            created_at_unix: crate::logger::unix_now(),
            files: Vec::new(),
            created_dropins: Vec::new(),
        })
    } else {
        BackupManifest {
            nginx_conf: nginx_conf.display().to_string(),
            mode: mode.as_str().into(),
            backup_port,
            created_at_unix: crate::logger::unix_now(),
            files: Vec::new(),
            created_dropins: Vec::new(),
        }
    };

    manifest.mode = mode.as_str().into();
    manifest.backup_port = backup_port;

    for (path, prev) in prev_contents {
        let Some(orig_text) = prev else {
            continue;
        };
        let orig_str = path.display().to_string();
        // 原始备份不可被二次 apply 覆盖，始终保留首次未修改前的干净副本
        if manifest.files.iter().any(|e| e.original_path == orig_str) {
            continue;
        }
        let (clean_orig, _, _) = unwrap_compat_blocks(orig_text);
        let safe_name = format!(
            "file_{}_{}.orig",
            manifest.files.len(),
            path.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("nginx.conf")
                .replace(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_'), "_")
        );
        atomic_write_regular_file(&backup_dir.join(&safe_name), clean_orig.as_bytes(), 0o600)?;
        manifest.files.push(BackupFileEntry {
            original_path: orig_str,
            backup_filename: safe_name,
        });
    }

    for dp in created_dropins {
        let ds = dp.display().to_string();
        if !manifest.created_dropins.contains(&ds) {
            manifest.created_dropins.push(ds);
        }
    }

    let manifest_json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| format!("序列化备份清单失败: {}", e))?;
    atomic_write_regular_file(&manifest_path, manifest_json.as_bytes(), 0o600)?;
    Ok(())
}

pub fn restore_miwifi_compat(
    explicit_conf: Option<&Path>,
    explicit_bin: Option<&Path>,
    backup_dir: &Path,
    ops: &dyn MiwifiOps,
) -> Result<RestoreResult, String> {
    let (nginx_bin, nginx_conf) = detect_nginx_paths(explicit_conf, explicit_bin);
    ensure_regular_non_symlink(&nginx_conf)?;
    let manifest_path = backup_dir.join("manifest.json");

    let mut overrides: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut restored_files = Vec::new();
    let mut removed_files = Vec::new();
    let mut warnings = Vec::new();

    if manifest_path.is_file() {
        let raw = read_regular_text(&manifest_path)?;
        let manifest: BackupManifest =
            serde_json::from_str(&raw).map_err(|e| format!("解析备份清单失败: {}", e))?;
        for entry in &manifest.files {
            let orig_path = PathBuf::from(&entry.original_path);
            let bak_path = backup_dir.join(&entry.backup_filename);
            let orig_text = read_regular_text(&bak_path)?;
            overrides.insert(orig_path, orig_text);
        }
        for dp_s in &manifest.created_dropins {
            let dp = PathBuf::from(dp_s);
            if dp.exists() {
                ensure_regular_non_symlink(&dp)?;
                removed_files.push(dp_s.clone());
            }
        }
    } else {
        // 兜底还原：即便备份目录丢失，也能从配置文件中的 `# BEGIN VANE-MIWIFI-COMPAT / # orig:` 标记无损还原
        warnings.push("未找到备份清单，已通过配置文件内的 VANE-MIWIFI-COMPAT 原始行标记执行兜底还原。".into());
        for f in discover_nginx_conf_files(&nginx_conf)? {
            if f.file_name().and_then(|s| s.to_str()) == Some(REDIRECT_DROPIN_NAME) {
                removed_files.push(f.display().to_string());
                continue;
            }
            let text = read_regular_text(&f)?;
            let (restored, found, _) = unwrap_compat_blocks(&text);
            if found {
                overrides.insert(f, restored);
            }
        }
    }

    if overrides.is_empty() && removed_files.is_empty() {
        return Err("未发现可还原的小米 nginx 兼容修改或备份".into());
    }

    // 还原前同样在临时镜像目录用 nginx -t 校验！
    // 若存在需删除的 dropin，在暂存镜像中将其清空以模拟删除
    let mut stage_overrides = overrides.clone();
    for rm in &removed_files {
        stage_overrides.insert(PathBuf::from(rm), String::new());
    }
    stage_nginx_tree_and_test(ops, &nginx_bin, &nginx_conf, &stage_overrides)?;

    for (path, content) in &overrides {
        atomic_write_regular_file(path, content.as_bytes(), 0o644)?;
        restored_files.push(path.display().to_string());
    }
    for rm in &removed_files {
        let p = Path::new(rm);
        if p.exists() {
            ensure_regular_non_symlink(p)?;
            fs::remove_file(p).map_err(|e| format!("删除跳转文件 {} 失败: {}", rm, e))?;
        }
    }

    ops.test_nginx_config(&nginx_bin, &nginx_conf)?;
    ops.reload_nginx(&nginx_bin, &nginx_conf)?;

    Ok(RestoreResult {
        restored_files,
        removed_files,
        reloaded: true,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct MockOps {
        fail_test_substr: Option<String>,
        fail_reload: bool,
        fail_probe: bool,
        tested_paths: Mutex<Vec<String>>,
        reloads: Mutex<usize>,
    }

    impl Default for MockOps {
        fn default() -> Self {
            Self {
                fail_test_substr: None,
                fail_reload: false,
                fail_probe: false,
                tested_paths: Mutex::new(Vec::new()),
                reloads: Mutex::new(0),
            }
        }
    }

    impl MiwifiOps for MockOps {
        fn test_nginx_config(&self, _nginx_bin: &Path, conf_path: &Path) -> Result<String, String> {
            self.tested_paths
                .lock()
                .unwrap()
                .push(conf_path.display().to_string());
            if let Some(ref pat) = self.fail_test_substr {
                if let Ok(files) = discover_nginx_conf_files(conf_path) {
                    for f in files {
                        if let Ok(t) = fs::read_to_string(&f) {
                            if t.contains(pat) {
                                return Err(format!("mock nginx -t failed on {}", pat));
                            }
                        }
                    }
                }
            }
            Ok("syntax is ok".into())
        }

        fn reload_nginx(&self, _nginx_bin: &Path, _conf_path: &Path) -> Result<String, String> {
            *self.reloads.lock().unwrap() += 1;
            if self.fail_reload {
                return Err("mock reload failed".into());
            }
            Ok(String::new())
        }

        fn probe_tcp_ready(&self, _addrs: &[SocketAddr], _timeout: Duration) -> Result<(), String> {
            if self.fail_probe {
                return Err("mock probe timeout".into());
            }
            Ok(())
        }
    }

    fn setup_fake_xiaomi_nginx() -> (PathBuf, PathBuf, PathBuf) {
        let root = std::env::temp_dir().join(format!("vane-miwifi-test-{}", crate::config::random_nonce()));
        let etc_nginx = root.join("etc_nginx");
        let conf_d = etc_nginx.join("conf.d");
        let backup_dir = root.join("backups");
        fs::create_dir_all(&conf_d).unwrap();

        let root_conf = etc_nginx.join("nginx.conf");
        fs::write(
            &root_conf,
            format!(
                "user root root;\nworker_processes 1;\nevents {{ worker_connections 256; }}\nhttp {{\n    include {}/conf.d/*.conf;\n}}\n",
                etc_nginx.display()
            ),
        )
        .unwrap();

        fs::write(
            conf_d.join("miwifi.conf"),
            "server {\n    listen 80 default_server;\n    listen [::]:80 default_server;\n    include 80-real-locations.conf;\n}\nserver {\n    listen 8080;\n    listen [::]:8099;\n}\n",
        )
        .unwrap();
        fs::write(etc_nginx.join("80-real-locations.conf"), "# real locations\n").unwrap();

        (root, root_conf, backup_dir)
    }

    #[test]
    fn rewrite_loopback_keep_is_idempotent_and_lossless_restorable() {
        let orig = "server {\n    listen 80 default_server;\n    listen [::]:80 default_server;\n    server_name _;\n}\n";
        let (r1, c1) = rewrite_nginx_conf_content(orig, MiwifiCompatMode::LoopbackKeep, 8081, false, 8444);
        assert_eq!(c1, 2);
        assert!(r1.contains("listen 127.0.0.1:80 default_server;"));
        assert!(r1.contains("listen 8081 default_server;"));
        assert!(r1.contains("listen [::]:8081 default_server;"));
        assert!(r1.contains("# BEGIN VANE-MIWIFI-COMPAT"));

        // 再次用不同端口 apply 必须幂等（先解包再重写，不会嵌套标记）
        let (r2, c2) = rewrite_nginx_conf_content(&r1, MiwifiCompatMode::LoopbackKeep, 8082, false, 8444);
        assert_eq!(c2, 2);
        assert_eq!(r2.matches("# BEGIN VANE-MIWIFI-COMPAT").count(), 2);
        assert!(r2.contains("listen 8082 default_server;"));
        assert!(!r2.contains("8081"));

        // 切换到 shift-port 必须释放 127.0.0.1:80
        let (r3, c3) = rewrite_nginx_conf_content(&r2, MiwifiCompatMode::ShiftPort, 8083, false, 8444);
        assert_eq!(c3, 2);
        assert!(!r3.contains("127.0.0.1:80"));
        assert!(r3.contains("listen 8083 default_server;"));
        assert!(r3.contains("listen [::]:8083 default_server;"));

        // 无损解包还原必须与原文件完全一致
        let (unwrapped, found, _) = unwrap_compat_blocks(&r3);
        assert!(found);
        assert_eq!(unwrapped, orig);
    }

    #[test]
    fn apply_discovers_conf_d_checks_port_collision_rolls_back_on_probe_failure_and_restores() {
        let (root, root_conf, backup_dir) = setup_fake_xiaomi_nginx();
        let miwifi_conf = root_conf.parent().unwrap().join("conf.d").join("miwifi.conf");
        let orig_miwifi = fs::read_to_string(&miwifi_conf).unwrap();

        let ok_ops = MockOps::default();

        // 1) 冲突校验：8080 已被小米 nginx 占用，必须直接拒绝
        let err_col = apply_miwifi_compat(
            &ApplyOptions {
                mode: MiwifiCompatMode::LoopbackKeep,
                backup_port: 8080,
                release_443: false,
                backup_https_port: 8444,
                redirect_domains: vec![],
                target_https_port: 443,
                nginx_conf: Some(root_conf.clone()),
                nginx_bin: Some(PathBuf::from("/usr/sbin/nginx")),
                backup_dir: backup_dir.clone(),
                dry_run: false,
            },
            &ok_ops,
        )
        .unwrap_err();
        assert!(err_col.contains("8080"));
        assert_eq!(fs::read_to_string(&miwifi_conf).unwrap(), orig_miwifi);

        // 2) dry-run 只预检不改盘
        let dry = apply_miwifi_compat(
            &ApplyOptions {
                mode: MiwifiCompatMode::LoopbackKeep,
                backup_port: 8081,
                release_443: false,
                backup_https_port: 8444,
                redirect_domains: vec![],
                target_https_port: 443,
                nginx_conf: Some(root_conf.clone()),
                nginx_bin: Some(PathBuf::from("/usr/sbin/nginx")),
                backup_dir: backup_dir.clone(),
                dry_run: true,
            },
            &ok_ops,
        )
        .unwrap();
        assert!(dry.dry_run && dry.preflight_ok && !dry.reloaded);
        assert_eq!(dry.changed_files.len(), 1);
        assert_eq!(fs::read_to_string(&miwifi_conf).unwrap(), orig_miwifi);

        // 3) 探活失败必须自动原子回滚，保持原文件完好
        let bad_probe_ops = MockOps {
            fail_probe: true,
            ..Default::default()
        };
        let err_probe = apply_miwifi_compat(
            &ApplyOptions {
                mode: MiwifiCompatMode::LoopbackKeep,
                backup_port: 8081,
                release_443: false,
                backup_https_port: 8444,
                redirect_domains: vec![],
                target_https_port: 443,
                nginx_conf: Some(root_conf.clone()),
                nginx_bin: Some(PathBuf::from("/usr/sbin/nginx")),
                backup_dir: backup_dir.clone(),
                dry_run: false,
            },
            &bad_probe_ops,
        )
        .unwrap_err();
        assert!(err_probe.contains("自动原子回滚"));
        assert_eq!(fs::read_to_string(&miwifi_conf).unwrap(), orig_miwifi);

        // 4) 正式应用成功 + 一键 restore 完整还原
        let applied = apply_miwifi_compat(
            &ApplyOptions {
                mode: MiwifiCompatMode::LoopbackKeep,
                backup_port: 8081,
                release_443: false,
                backup_https_port: 8444,
                redirect_domains: vec![],
                target_https_port: 443,
                nginx_conf: Some(root_conf.clone()),
                nginx_bin: Some(PathBuf::from("/usr/sbin/nginx")),
                backup_dir: backup_dir.clone(),
                dry_run: false,
            },
            &ok_ops,
        )
        .unwrap();
        assert!(applied.reloaded && applied.probe_ok);
        let after = fs::read_to_string(&miwifi_conf).unwrap();
        assert!(after.contains("listen 127.0.0.1:80 default_server;"));
        assert!(after.contains("listen 8081 default_server;"));
        assert!(backup_dir.join("manifest.json").is_file());

        let restored = restore_miwifi_compat(
            Some(&root_conf),
            Some(Path::new("/usr/sbin/nginx")),
            &backup_dir,
            &ok_ops,
        )
        .unwrap();
        assert!(restored.reloaded);
        assert_eq!(fs::read_to_string(&miwifi_conf).unwrap(), orig_miwifi);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn nginx_redirect_mode_creates_and_restores_dropin() {
        let (root, root_conf, backup_dir) = setup_fake_xiaomi_nginx();
        let dropin = root_conf.parent().unwrap().join("conf.d").join(REDIRECT_DROPIN_NAME);
        let ok_ops = MockOps::default();

        let res = apply_miwifi_compat(
            &ApplyOptions {
                mode: MiwifiCompatMode::NginxRedirect,
                backup_port: 8081,
                release_443: false,
                backup_https_port: 8444,
                redirect_domains: vec!["nas.example.com".into(), "*.home.example.com".into()],
                target_https_port: 443,
                nginx_conf: Some(root_conf.clone()),
                nginx_bin: Some(PathBuf::from("/usr/sbin/nginx")),
                backup_dir: backup_dir.clone(),
                dry_run: false,
            },
            &ok_ops,
        )
        .unwrap();
        assert!(res.reloaded);
        assert!(dropin.is_file());
        let dropin_text = fs::read_to_string(&dropin).unwrap();
        assert!(dropin_text.contains("server_name nas.example.com *.home.example.com;"));
        assert!(dropin_text.contains("return 308 https://$host$request_uri;"));

        let restored = restore_miwifi_compat(
            Some(&root_conf),
            Some(Path::new("/usr/sbin/nginx")),
            &backup_dir,
            &ok_ops,
        )
        .unwrap();
        assert!(restored.reloaded);
        assert!(!dropin.exists());

        let _ = fs::remove_dir_all(&root);
    }
}
