//! 全量配置结构、默认值、校验逻辑与掉电安全原子落盘。
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const SECRET_PATH_PLACEHOLDER: &str = "/_vane_init_change_me";
pub const UNCHANGED_SENTINEL: &str = "__UNCHANGED__";
const MAX_CONFIG_FILE_BYTES: u64 = 4 * 1024 * 1024;

// ---------------------------------------------------------------------------
// 顶层配置
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Config {
    pub system: SystemConfig,
    pub modules: ModulesConfig,
    pub module_reauth: ModuleReauthConfig,
    pub admin: AdminConfig,
    pub web_terminal: WebTerminalConfig,
    pub security: SecurityConfig,
    pub firewall: FirewallConfig,
    pub monitor: MonitorConfig,
    pub docker: DockerConfig,
    pub update: UpdateConfig,
    pub dns_providers: BTreeMap<String, DnsProviderConfig>,
    pub ddns: Vec<DdnsConfig>,
    pub acme: Vec<AcmeConfig>,
    pub reverse_proxy: Vec<ReverseProxyConfig>,
    pub proxy_auth_users: Vec<ProxyAuthUser>,
    pub port_forwards: Vec<PortForwardConfig>,
    pub stun: Vec<StunConfig>,
    pub cron: Vec<CronConfig>,
    pub notifications: Vec<NotificationConfig>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            system: SystemConfig::default(),
            modules: ModulesConfig::default(),
            module_reauth: ModuleReauthConfig::default(),
            admin: AdminConfig::default(),
            web_terminal: WebTerminalConfig::default(),
            security: SecurityConfig::default(),
            firewall: FirewallConfig::default(),
            monitor: MonitorConfig::default(),
            docker: DockerConfig::default(),
            update: UpdateConfig::default(),
            dns_providers: BTreeMap::new(),
            ddns: Vec::new(),
            acme: Vec::new(),
            reverse_proxy: Vec::new(),
            proxy_auth_users: Vec::new(),
            port_forwards: Vec::new(),
            stun: Vec::new(),
            cron: Vec::new(),
            notifications: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct SystemConfig {
    pub language: String,
    pub timezone_offset: String,
    pub worker_threads: u8,
    pub log_ring_capacity: usize,
    pub global_max_conns: usize,
}

impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            language: "zh".into(),
            timezone_offset: "UTC".into(),
            worker_threads: 2,
            log_ring_capacity: 300,
            global_max_conns: 512,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ModulesConfig {
    pub reverse_proxy: bool,
    pub port_forward: bool,
    pub ddns: bool,
    pub acme: bool,
    pub stun: bool,
    pub web_terminal: bool,
    pub cron: bool,
    pub docker: bool,
}

impl Default for ModulesConfig {
    fn default() -> Self {
        Self {
            reverse_proxy: true,
            port_forward: true,
            ddns: true,
            acme: true,
            stun: false,
            web_terminal: false,
            cron: false,
            docker: true,
        }
    }
}

pub const MODULE_NAMES: &[&str] =
    &["reverse_proxy", "port_forward", "ddns", "acme", "stun", "web_terminal", "cron", "docker"];

impl ModulesConfig {
    pub fn get(&self, name: &str) -> Option<bool> {
        Some(match name {
            "reverse_proxy" => self.reverse_proxy,
            "port_forward" => self.port_forward,
            "ddns" => self.ddns,
            "acme" => self.acme,
            "stun" => self.stun,
            "web_terminal" => self.web_terminal,
            "cron" => self.cron,
            "docker" => self.docker,
            _ => return None,
        })
    }

    pub fn set(&mut self, name: &str, v: bool) -> bool {
        let slot = match name {
            "reverse_proxy" => &mut self.reverse_proxy,
            "port_forward" => &mut self.port_forward,
            "ddns" => &mut self.ddns,
            "acme" => &mut self.acme,
            "stun" => &mut self.stun,
            "web_terminal" => &mut self.web_terminal,
            "cron" => &mut self.cron,
            "docker" => &mut self.docker,
            _ => return false,
        };
        *slot = v;
        true
    }
}

/// 按子模块独立控制的二次验证开关（覆盖全部 8 个可插拔子模块；仪表盘/日志/设置不在此列）
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ModuleReauthConfig {
    pub reverse_proxy: bool,
    pub port_forward: bool,
    pub ddns: bool,
    pub acme: bool,
    pub stun: bool,
    pub web_terminal: bool,
    pub cron: bool,
    pub docker: bool,
}

impl ModuleReauthConfig {
    pub fn get(&self, name: &str) -> Option<bool> {
        Some(match name {
            "reverse_proxy" => self.reverse_proxy,
            "port_forward" => self.port_forward,
            "ddns" => self.ddns,
            "acme" => self.acme,
            "stun" => self.stun,
            "web_terminal" => self.web_terminal,
            "cron" => self.cron,
            "docker" => self.docker,
            _ => return None,
        })
    }

    pub fn set(&mut self, name: &str, v: bool) -> bool {
        let slot = match name {
            "reverse_proxy" => &mut self.reverse_proxy,
            "port_forward" => &mut self.port_forward,
            "ddns" => &mut self.ddns,
            "acme" => &mut self.acme,
            "stun" => &mut self.stun,
            "web_terminal" => &mut self.web_terminal,
            "cron" => &mut self.cron,
            "docker" => &mut self.docker,
            _ => return false,
        };
        *slot = v;
        true
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasskeyEntry {
    pub id: String,
    pub name: String,
    pub rp_id: String,
    pub alg: i32,
    pub pubkey_b64: String,
    #[serde(default)]
    pub sign_count: u32,
    #[serde(default)]
    pub created_at: u64,
    #[serde(default)]
    pub last_used_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AdminConfig {
    pub listen_lan: Vec<String>,
    pub canonical_origin: String,
    pub secret_path: String,
    pub username: String,
    pub must_change_password: bool,
    pub password_login_enabled: bool,
    pub password_hash: String,
    pub totp_enabled: bool,
    pub totp_secret: String,
    /// TOTP 已接受的最大时间步长（单调水位线，持久化防重启后重放）
    pub totp_last_step: u64,
    pub totp_recovery_hashes: Vec<String>,
    /// 是否启用 WebAuthn / Passkey 通行密钥登录与二次验证
    pub passkey_enabled: bool,
    pub passkeys: Vec<PasskeyEntry>,
    pub session_ttl_secs: u64,
    pub docker_socket: String,
    /// 额外受信 Origin（例如本地开发时前端 dev server），默认空
    pub extra_allowed_origins: Vec<String>,
    /// 可选：自定义管理面板证书路径（留空则自动生成本地自签 ECDSA 证书或复用 ACME 证书）
    pub tls_cert_path: String,
    pub tls_key_path: String,
    /// 是否允许通过 Web 上传经 Ed25519 验签的二进制更新包（默认 true：存在内置官方公钥或
    /// config.toml 配置的 update_signing_public_key 时开箱可用；设为 false 可彻底禁用 Web 上传；
    /// 仅允许通过本地 config.toml 修改，严禁经 Web API 变更）
    #[serde(default = "default_true")]
    pub allow_manual_update_upload: bool,
    /// 可选：自定义手动更新包 Ed25519 验签公钥（32 字节 hex 或 base64；留空时使用二进制内置官方公钥，
    /// 若当前构建未内置官方公钥且此处留空则拒绝上传；仅允许通过本地 config.toml 修改）
    #[serde(default)]
    pub update_signing_public_key: String,
    /// 是否允许计划任务执行宿主机命令 CronAction::Exec（默认关闭，仅由配置文件显式开启）
    #[serde(default)]
    pub allow_cron_exec: bool,
}

impl AdminConfig {
    /// 是否为合法的纯通行密钥（禁用密码登录且已绑定至少一个 Passkey）配置
    pub fn is_passkey_only(&self) -> bool {
        !self.password_login_enabled && self.passkey_enabled && !self.passkeys.is_empty()
    }
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            listen_lan: vec!["192.168.1.1:23456".into()],
            canonical_origin: "https://192.168.1.1:23456".into(),
            secret_path: "/".into(),
            username: "admin".into(),
            must_change_password: true,
            password_login_enabled: true,
            password_hash: String::new(),
            totp_enabled: false,
            totp_secret: String::new(),
            totp_last_step: 0,
            totp_recovery_hashes: Vec::new(),
            passkey_enabled: false,
            passkeys: Vec::new(),
            session_ttl_secs: 3600,
            docker_socket: "/var/run/docker.sock".into(),
            extra_allowed_origins: Vec::new(),
            tls_cert_path: String::new(),
            tls_key_path: String::new(),
            allow_manual_update_upload: true,
            update_signing_public_key: String::new(),
            allow_cron_exec: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct WebTerminalConfig {
    pub shell: String,
    pub default_cwd: String,
    pub idle_timeout_secs: u64,
    pub max_sessions: usize,
    pub require_reauth: bool,
}

impl Default for WebTerminalConfig {
    fn default() -> Self {
        Self {
            shell: "auto".into(),
            default_cwd: "/root".into(),
            idle_timeout_secs: 900,
            max_sessions: 10,
            require_reauth: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct SecurityConfig {
    pub tls_handshake_timeout_secs: u64,
    pub http_header_timeout_secs: u64,
    pub max_login_failures: u32,
    pub ban_duration_secs: u64,
    pub kernel_ban_offload: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            tls_handshake_timeout_secs: 5,
            http_header_timeout_secs: 10,
            max_login_failures: 5,
            ban_duration_secs: 1800,
            kernel_ban_offload: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct FirewallConfig {
    pub auto_manage: bool,
    pub backend: String,
    pub wan_interfaces: Vec<String>,
    pub lan_interfaces: Vec<String>,
    /// 允许反向代理监听器在 WAN INPUT 放行标准 Web 端口 80 / 443（默认 false；仅豁免 reverse_proxy，
    /// 不影响 port_forwards / kernel_dnat 与本机上游 SSRF 防护，开启需通过二次验证）
    #[serde(default)]
    pub allow_wan_web_ports: bool,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            auto_manage: true,
            backend: "auto".into(),
            wan_interfaces: vec!["pppoe-wan".into()],
            lan_interfaces: vec!["br-lan".into()],
            allow_wan_web_ports: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct MonitorConfig {
    pub interfaces: Vec<String>,
    pub thermal_path: String,
    pub temp_alert_celsius: u8,
    pub mem_low_mb: u64,
    pub alert_cooldown_secs: u64,
    pub sample_interval_secs: u64,
    pub top_processes: usize,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            interfaces: vec!["pppoe-wan".into(), "br-lan".into()],
            thermal_path: String::new(),
            temp_alert_celsius: 85,
            mem_low_mb: 32,
            alert_cooldown_secs: 1800,
            sample_interval_secs: 2,
            top_processes: 10,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct DockerConfig {
    pub protected_containers: Vec<String>,
    pub log_tail_default: u32,
    pub log_timestamps: bool,
}

impl Default for DockerConfig {
    fn default() -> Self {
        Self { protected_containers: vec!["vane".into()], log_tail_default: 200, log_timestamps: false }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct DnsProviderConfig {
    pub provider: String,
    /// Cloudflare API Token / 阿里云 AccessKeyId / DNSPod SecretId
    pub api_token: String,
    /// 阿里云 AccessKeySecret / DNSPod SecretKey（Cloudflare 无需）
    pub secret_key: String,
    pub happy_eyeballs_delay_ms: u64,
    /// 可选显式托管区域，减少发现权限；Cloudflare 可同时配置 zone_id。
    pub zone_name: String,
    pub zone_id: String,
}

impl Default for DnsProviderConfig {
    fn default() -> Self {
        Self { provider: "cloudflare".into(), api_token: String::new(), secret_key: String::new(), happy_eyeballs_delay_ms: 250, zone_name: String::new(), zone_id: String::new() }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DdnsSource {
    Interface {
        name: String,
        #[serde(default)]
        preferred_subnet: String,
        #[serde(default)]
        index: usize,
    },
    PrefixAndIid {
        prefix_iface: String,
        iid: String,
    },
    NeighborMac {
        prefix_iface: String,
        mac: String,
    },
    ExternalUrl {
        #[serde(default)]
        url_v4: String,
        #[serde(default)]
        url_v6: String,
    },
    CustomHttpExtract {
        url: String,
    },
}

impl Default for DdnsSource {
    fn default() -> Self {
        DdnsSource::Interface { name: "pppoe-wan".into(), preferred_subnet: String::new(), index: 0 }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct CustomHttpTemplate {
    pub method: String,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub success_keyword: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct DdnsConfig {
    pub name: String,
    pub enabled: bool,
    /// dns_providers 中的账号 id，或 "custom_http"
    pub provider: String,
    pub domain: String,
    pub records: Vec<String>,
    pub source: DdnsSource,
    pub on_missing_public_ip: String,
    pub ttl: u32,
    pub proxied: bool,
    pub line: String,
    pub comment: String,
    pub split_dns_lan_ips: Vec<String>,
    pub firewall_allow_tcp_ports: Vec<u16>,
    pub firewall_allow_udp_ports: Vec<u16>,
    pub custom_http: CustomHttpTemplate,
    /// custom_http 模板变量 {{token}}
    pub token: String,
    pub reconcile_interval_secs: u64,
}

impl Default for DdnsConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            provider: String::new(),
            domain: String::new(),
            records: vec!["A".into(), "AAAA".into()],
            source: DdnsSource::default(),
            on_missing_public_ip: "keep_existing".into(),
            ttl: 600,
            proxied: false,
            line: "default".into(),
            comment: String::new(),
            split_dns_lan_ips: Vec::new(),
            firewall_allow_tcp_ports: Vec::new(),
            firewall_allow_udp_ports: Vec::new(),
            custom_http: CustomHttpTemplate::default(),
            token: String::new(),
            reconcile_interval_secs: 900,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeployHook {
    CopyToDir {
        dir: String,
    },
    Webhook {
        url: String,
        #[serde(default)]
        include_private_key: bool,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AcmeConfig {
    pub enabled: bool,
    pub domain: String,
    pub extra_domains: Vec<String>,
    pub email: String,
    pub dns_provider: String,
    pub cert_dir: String,
    pub renew_before_days: u32,
    /// letsencrypt | letsencrypt_staging | zerossl | buypass | google | https://自定义 Directory URL
    pub directory_url: String,
    pub eab_kid: String,
    pub eab_hmac_key: String,
    pub challenge_alias_domain: String,
    pub propagation_timeout_secs: u64,
    pub deploy_hooks: Vec<DeployHook>,
    /// 签发后是否同时作为管理面板证书
    pub use_for_admin: bool,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            domain: String::new(),
            extra_domains: Vec::new(),
            email: String::new(),
            dns_provider: String::new(),
            cert_dir: "/data/vane/certs".into(),
            renew_before_days: 30,
            directory_url: "letsencrypt".into(),
            eab_kid: String::new(),
            eab_hmac_key: String::new(),
            challenge_alias_domain: String::new(),
            propagation_timeout_secs: 180,
            deploy_hooks: Vec::new(),
            use_for_admin: false,
        }
    }
}

/// 反向代理独立前置门禁访问账号（与 Vane 管理员账号与会话池完全隔离）
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ProxyAuthUser {
    pub username: String,
    pub password_hash: String,
    pub enabled: bool,
    pub session_ttl_secs: u64,
    pub note: String,
}

impl Default for ProxyAuthUser {
    fn default() -> Self {
        Self {
            username: String::new(),
            password_hash: String::new(),
            enabled: true,
            session_ttl_secs: 43_200,
            note: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ReverseProxyRule {
    pub enabled: bool,
    pub host: String,
    pub path_prefix: String,
    pub strip_prefix: bool,
    /// proxy | redirect | static
    pub mode: String,
    pub upstream: String,
    pub websocket: bool,
    /// strict | pinned_sha256 | insecure_skip_verify
    pub upstream_tls_mode: String,
    pub upstream_cert_sha256: String,
    pub upstream_sni: String,
    pub upstream_host_header: String,
    pub sanitize_forwarded_headers: bool,
    pub request_headers_set: BTreeMap<String, String>,
    pub request_headers_remove: Vec<String>,
    pub response_headers_set: BTreeMap<String, String>,
    pub response_headers_remove: Vec<String>,
    pub auth_gate: bool,
    pub auth_gate_users: Vec<String>,
    pub allowed_cidrs: Vec<String>,
    pub denied_cidrs: Vec<String>,
    pub max_body_mb: u64,
    pub read_timeout_secs: u64,
    pub redirect_url: String,
    pub redirect_code: u16,
    pub static_status: u16,
    pub static_content_type: String,
    pub static_body: String,
}

impl Default for ReverseProxyRule {
    fn default() -> Self {
        Self {
            enabled: true,
            host: String::new(),
            path_prefix: "/".into(),
            strip_prefix: false,
            mode: "proxy".into(),
            upstream: String::new(),
            websocket: true,
            upstream_tls_mode: "strict".into(),
            upstream_cert_sha256: String::new(),
            upstream_sni: String::new(),
            upstream_host_header: String::new(),
            sanitize_forwarded_headers: true,
            request_headers_set: BTreeMap::new(),
            request_headers_remove: Vec::new(),
            response_headers_set: BTreeMap::new(),
            response_headers_remove: Vec::new(),
            auth_gate: false,
            auth_gate_users: Vec::new(),
            allowed_cidrs: Vec::new(),
            denied_cidrs: Vec::new(),
            max_body_mb: 0,
            read_timeout_secs: 120,
            redirect_url: String::new(),
            redirect_code: 302,
            static_status: 200,
            static_content_type: "text/plain; charset=utf-8".into(),
            static_body: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ReverseProxyConfig {
    pub name: String,
    pub enabled: bool,
    pub stack: String,
    /// 监听模式：tls_auto（HTTPS + 明文自动 308 跳转，默认）| http_redirect（纯 HTTP 308 跳转 HTTPS）| http_plain（纯明文内网反代）
    pub listen_mode: String,
    pub listen_port: u16,
    /// 可选：为 tls_auto 监听器自动挂载伴生明文 HTTP 重定向端口（如 443 监听器填 80），共享同一套域名规则；0 表示不启用
    pub http_redirect_port: u16,
    /// 可选：明文 HTTP 308 跳转目标 HTTPS 端口；0 表示自动（tls_auto 非 80 端口用自身 listen_port，http_redirect 或 80 端口默认 443）
    pub redirect_https_port: u16,
    /// 可选：限定监听的网卡（如 br-lan / tailscale0 / pppoe-wan），留空表示全部网卡
    pub bind_interface: String,
    /// 可选：显式绑定 IP 列表（如 ["192.168.31.1", "100.83.68.168", "::"]），用于与保留 127.0.0.1:80 的小米系统 nginx 零冲突共存；留空表示双栈通配绑定
    pub bind_addresses: Vec<String>,
    pub strict_sni: bool,
    pub open_wan_firewall: bool,
    pub max_concurrent_conns: usize,
    pub rules: Vec<ReverseProxyRule>,
}

impl Default for ReverseProxyConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            stack: "dual".into(),
            listen_mode: "tls_auto".into(),
            listen_port: 8443,
            http_redirect_port: 0,
            redirect_https_port: 0,
            bind_interface: String::new(),
            bind_addresses: Vec::new(),
            strict_sni: true,
            open_wan_firewall: true,
            max_concurrent_conns: 256,
            rules: Vec::new(),
        }
    }
}

impl ReverseProxyConfig {
    /// 计算明文 HTTP 收到匹配请求时应 308 跳转的目标 HTTPS 端口
    pub fn effective_redirect_https_port(&self) -> u16 {
        if self.redirect_https_port != 0 {
            self.redirect_https_port
        } else if self.listen_mode == "http_redirect" || self.listen_port == 80 {
            443
        } else {
            self.listen_port
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct PortForwardConfig {
    pub name: String,
    pub enabled: bool,
    /// tcp | udp | tcp_udp
    pub proto: String,
    pub stack: String,
    /// userspace_splice | kernel_dnat
    pub engine: String,
    pub listen_port: u16,
    pub bind_interface: String,
    pub source_ip: String,
    pub target: String,
    pub targets: Vec<String>,
    /// failover | round_robin
    pub load_balance: String,
    /// none | v1 | v2
    pub send_proxy_protocol: String,
    pub open_wan_firewall: bool,
    pub max_concurrent_conns: usize,
    pub allowed_cidrs: Vec<String>,
    pub allowed_time_window: String,
    /// 一键临时开门租约到期时间（0 表示不限期）
    pub expire_at_unix: u64,
    pub udp_session_timeout_secs: u64,
    pub tcp_idle_timeout_secs: u64,
    pub health_check_interval_secs: u64,
}

impl Default for PortForwardConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            proto: "tcp".into(),
            stack: "dual".into(),
            engine: "userspace_splice".into(),
            listen_port: 0,
            bind_interface: String::new(),
            source_ip: String::new(),
            target: String::new(),
            targets: Vec::new(),
            load_balance: "failover".into(),
            send_proxy_protocol: "none".into(),
            open_wan_firewall: true,
            max_concurrent_conns: 64,
            allowed_cidrs: Vec::new(),
            allowed_time_window: String::new(),
            expire_at_unix: 0,
            udp_session_timeout_secs: 60,
            tcp_idle_timeout_secs: 3600,
            health_check_interval_secs: 10,
        }
    }
}

impl PortForwardConfig {
    pub fn effective_targets(&self) -> Vec<String> {
        if !self.targets.is_empty() {
            self.targets.clone()
        } else if !self.target.is_empty() {
            vec![self.target.clone()]
        } else {
            Vec::new()
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct CloudflareRedirectConfig {
    pub zone_id: String,
    pub ruleset_id: String,
    pub rule_id: String,
    pub api_token: String,
    /// 固定入口域名，例如 go.home.example.com
    pub source_host: String,
    /// 跳转目标模板，支持 {{ip}} {{port}} {{public_addr}}
    pub target_template: String,
    pub status_code: u16,
}

impl Default for CloudflareRedirectConfig {
    fn default() -> Self {
        Self {
            zone_id: String::new(),
            ruleset_id: String::new(),
            rule_id: String::new(),
            api_token: String::new(),
            source_host: String::new(),
            target_template: "https://{{public_addr}}".into(),
            status_code: 302,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct StunConfig {
    pub name: String,
    pub enabled: bool,
    pub proto: String,
    pub local_port: u16,
    pub stun_server: String,
    pub stun_servers: Vec<String>,
    pub keepalive_secs: u64,
    pub webhook_url: String,
    pub bind_rule: String,
    pub on_change_cloudflare_redirect: Option<CloudflareRedirectConfig>,
}

impl Default for StunConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            proto: "udp".into(),
            local_port: 0,
            stun_server: String::new(),
            stun_servers: Vec::new(),
            keepalive_secs: 25,
            webhook_url: String::new(),
            bind_rule: String::new(),
            on_change_cloudflare_redirect: None,
        }
    }
}

impl StunConfig {
    pub fn servers(&self) -> Vec<String> {
        let mut v = Vec::new();
        if !self.stun_server.is_empty() {
            v.push(self.stun_server.clone());
        }
        for s in &self.stun_servers {
            if !v.contains(s) {
                v.push(s.clone());
            }
        }
        v
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CronAction {
    DockerPruneImages {
        #[serde(default = "default_true")]
        dangling_only: bool,
    },
    DockerRestartContainer {
        container: String,
    },
    RuleToggle {
        /// port_forward | reverse_proxy
        target_kind: String,
        rule: String,
        enable: bool,
    },
    HttpRequest {
        #[serde(default = "default_get")]
        method: String,
        url: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        body: String,
    },
    Exec {
        program: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        cwd: String,
    },
}

fn default_true() -> bool {
    true
}
fn default_get() -> String {
    "GET".into()
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct CronConfig {
    pub name: String,
    pub enabled: bool,
    pub schedule: String,
    pub timeout_secs: u64,
    pub action: CronAction,
    pub notify_on_failure: bool,
}

impl Default for CronConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            schedule: "0 0 4 * * *".into(),
            timeout_secs: 60,
            action: CronAction::DockerPruneImages { dangling_only: true },
            notify_on_failure: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct NotificationConfig {
    pub name: String,
    pub enabled: bool,
    /// webhook | bark | telegram | wecom | feishu | dingtalk | ntfy | gotify
    pub provider: String,
    /// 订阅事件，空表示全部
    pub events: Vec<String>,
    /// Webhook / 机器人地址 / Bark 或 Ntfy 或 Gotify 服务器地址（含密钥时加密保存）
    pub url: String,
    /// Telegram Bot Token / Bark Device Key / Gotify App Token
    pub token: String,
    pub chat_id: String,
    /// 钉钉 / 飞书加签密钥
    pub secret: String,
    pub method: String,
    pub headers: BTreeMap<String, String>,
    pub body_template: String,
    pub min_severity: String,
}

impl Default for NotificationConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            provider: "webhook".into(),
            events: Vec::new(),
            url: String::new(),
            token: String::new(),
            chat_id: String::new(),
            secret: String::new(),
            method: "POST".into(),
            headers: BTreeMap::new(),
            body_template: String::new(),
            min_severity: "info".into(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct UpdateConfig {
    /// 是否定期自动检查 GitHub Release 新版本（默认关闭；仅提醒，永不自动更新）
    pub auto_check: bool,
    /// 自动检查间隔小时数 (1..=168)
    pub check_interval_hours: u64,
    /// GitHub 仓库标识 `<owner>/<repo>`
    pub repo: String,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            auto_check: false,
            check_interval_hours: 24,
            repo: "xinghaix/vane".into(),
        }
    }
}

// ---------------------------------------------------------------------------
// 敏感字段枚举（Vault 自动加封 / 脱敏 / 保留未修改密文）
// ---------------------------------------------------------------------------

/// 对 Vault 字段路径中的动态段（规则名/域名/Header 名）做无歧义转义，杜绝 '.' 拼接碰撞
pub fn encode_secret_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for ch in seg.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '.' => out.push_str("%2E"),
            _ => out.push(ch),
        }
    }
    out
}

/// 解析 32 字节 Ed25519 公钥（支持 64 位 hex 或标准/URL-safe base64，可选 `ed25519:` 前缀）
pub fn decode_ed25519_public_key(raw: &str) -> Option<[u8; 32]> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
    use base64::Engine;
    let trimmed = raw.trim();
    let s = trimmed
        .strip_prefix("ed25519:")
        .or_else(|| trimmed.strip_prefix("ED25519:"))
        .unwrap_or(trimmed)
        .trim();
    if s.is_empty() {
        return None;
    }
    let bytes = if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        (0..32)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok())
            .collect::<Option<Vec<u8>>>()?
    } else {
        STANDARD
            .decode(s)
            .or_else(|_| STANDARD_NO_PAD.decode(s))
            .or_else(|_| URL_SAFE_NO_PAD.decode(s))
            .ok()?
    };
    if bytes.len() != 32 || bytes.iter().all(|&b| b == 0) {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

impl Config {
    /// 遍历全部 L2 运行时可逆机密字段，回调参数为 (无歧义规范路径 AAD, 历史 v1 路径 AAD, 字段值)
    pub fn for_each_secret_with_legacy_mut(&mut self, mut f: impl FnMut(&str, &str, &mut String)) {
        f("admin.totp_secret", "admin.totp_secret", &mut self.admin.totp_secret);
        for (id, p) in self.dns_providers.iter_mut() {
            let eid = encode_secret_segment(id);
            f(
                &format!("dns_providers.{}.api_token", eid),
                &format!("dns_providers.{}.api_token", id),
                &mut p.api_token,
            );
            f(
                &format!("dns_providers.{}.secret_key", eid),
                &format!("dns_providers.{}.secret_key", id),
                &mut p.secret_key,
            );
        }
        for d in self.ddns.iter_mut() {
            let ename = encode_secret_segment(&d.name);
            f(&format!("ddns.{}.token", ename), &format!("ddns.{}.token", d.name), &mut d.token);
            f(
                &format!("ddns.{}.custom_http.url", ename),
                &format!("ddns.{}.custom_http.url", d.name),
                &mut d.custom_http.url,
            );
            f(
                &format!("ddns.{}.custom_http.body", ename),
                &format!("ddns.{}.custom_http.body", d.name),
                &mut d.custom_http.body,
            );
            for (header, value) in &mut d.custom_http.headers {
                let ehdr = encode_secret_segment(header);
                f(
                    &format!("ddns.{}.custom_http.headers.{}", ename, ehdr),
                    &format!("ddns.{}.custom_http.headers.{}", d.name, header),
                    value,
                );
            }
            match &mut d.source {
                DdnsSource::ExternalUrl { url_v4, url_v6 } => {
                    f(
                        &format!("ddns.{}.source.url_v4", ename),
                        &format!("ddns.{}.source.url_v4", d.name),
                        url_v4,
                    );
                    f(
                        &format!("ddns.{}.source.url_v6", ename),
                        &format!("ddns.{}.source.url_v6", d.name),
                        url_v6,
                    );
                }
                DdnsSource::CustomHttpExtract { url } => f(
                    &format!("ddns.{}.source.url", ename),
                    &format!("ddns.{}.source.url", d.name),
                    url,
                ),
                _ => {}
            }
        }
        for a in self.acme.iter_mut() {
            let edom = encode_secret_segment(&a.domain);
            f(
                &format!("acme.{}.eab_hmac_key", edom),
                &format!("acme.{}.eab_hmac_key", a.domain),
                &mut a.eab_hmac_key,
            );
            for (i, h) in a.deploy_hooks.iter_mut().enumerate() {
                if let DeployHook::Webhook { url, .. } = h {
                    f(
                        &format!("acme.{}.deploy_hooks.{}.url", edom, i),
                        &format!("acme.{}.deploy_hooks.{}.url", a.domain, i),
                        url,
                    );
                }
            }
        }
        for s in self.stun.iter_mut() {
            let ename = encode_secret_segment(&s.name);
            f(
                &format!("stun.{}.webhook_url", ename),
                &format!("stun.{}.webhook_url", s.name),
                &mut s.webhook_url,
            );
            if let Some(cf) = s.on_change_cloudflare_redirect.as_mut() {
                f(
                    &format!("stun.{}.on_change_cloudflare_redirect.api_token", ename),
                    &format!("stun.{}.on_change_cloudflare_redirect.api_token", s.name),
                    &mut cf.api_token,
                );
            }
        }
        for c in self.cron.iter_mut() {
            let ename = encode_secret_segment(&c.name);
            if let CronAction::HttpRequest { url, headers, body, .. } = &mut c.action {
                f(
                    &format!("cron.{}.action.url", ename),
                    &format!("cron.{}.action.url", c.name),
                    url,
                );
                f(
                    &format!("cron.{}.action.body", ename),
                    &format!("cron.{}.action.body", c.name),
                    body,
                );
                for (h, v) in headers.iter_mut() {
                    let ehdr = encode_secret_segment(h);
                    f(
                        &format!("cron.{}.action.headers.{}", ename, ehdr),
                        &format!("cron.{}.action.headers.{}", c.name, h),
                        v,
                    );
                }
            }
        }
        for n in self.notifications.iter_mut() {
            let ename = encode_secret_segment(&n.name);
            f(
                &format!("notifications.{}.url", ename),
                &format!("notifications.{}.url", n.name),
                &mut n.url,
            );
            f(
                &format!("notifications.{}.token", ename),
                &format!("notifications.{}.token", n.name),
                &mut n.token,
            );
            f(
                &format!("notifications.{}.secret", ename),
                &format!("notifications.{}.secret", n.name),
                &mut n.secret,
            );
            f(
                &format!("notifications.{}.body_template", ename),
                &format!("notifications.{}.body_template", n.name),
                &mut n.body_template,
            );
            for (header, value) in &mut n.headers {
                let ehdr = encode_secret_segment(header);
                f(
                    &format!("notifications.{}.headers.{}", ename, ehdr),
                    &format!("notifications.{}.headers.{}", n.name, header),
                    value,
                );
            }
        }
        for rp in self.reverse_proxy.iter_mut() {
            let erp = encode_secret_segment(&rp.name);
            for (i, rule) in rp.rules.iter_mut().enumerate() {
                for (header, value) in &mut rule.request_headers_set {
                    let ehdr = encode_secret_segment(header);
                    f(
                        &format!("reverse_proxy.{}.rules.{}.request_headers_set.{}", erp, i, ehdr),
                        &format!("reverse_proxy.{}.rules.{}.request_headers_set.{}", rp.name, i, header),
                        value,
                    );
                }
            }
        }
    }

    /// 遍历全部 L2 运行时可逆机密字段，回调参数为 (无歧义规范路径 AAD, 字段值)
    pub fn for_each_secret_mut(&mut self, mut f: impl FnMut(&str, &mut String)) {
        self.for_each_secret_with_legacy_mut(|canonical, _legacy, v| f(canonical, v));
    }

    pub fn secret_map(&self) -> BTreeMap<String, String> {
        let mut c = self.clone();
        let mut m = BTreeMap::new();
        c.for_each_secret_mut(|p, v| {
            m.insert(p.to_string(), v.clone());
        });
        m
    }

    pub fn secret_map_with_legacy(&self) -> BTreeMap<String, (String, String)> {
        let mut c = self.clone();
        let mut m = BTreeMap::new();
        c.for_each_secret_with_legacy_mut(|p, legacy, v| {
            m.insert(p.to_string(), (legacy.to_string(), v.clone()));
        });
        m
    }

    pub fn timezone_offset_secs(&self) -> i64 {
        parse_tz_offset(&self.system.timezone_offset).unwrap_or(0)
    }

    pub fn admin_listen_addrs(&self) -> Vec<SocketAddr> {
        self.admin.listen_lan.iter().filter_map(|s| s.parse().ok()).collect()
    }

    pub fn admin_port(&self) -> u16 {
        self.admin_listen_addrs().first().map(|a| a.port()).unwrap_or(23456)
    }

    pub fn admin_ports(&self) -> Vec<u16> {
        let mut ports: Vec<u16> = self.admin_listen_addrs().into_iter().map(|a| a.port()).collect();
        if ports.is_empty() {
            ports.push(23456);
        }
        ports
    }

    /// 检查指定子模块是否要求二次身份验证（兼容历史 web_terminal.require_reauth 配置）
    pub fn module_requires_reauth(&self, name: &str) -> bool {
        self.module_reauth.get(name).unwrap_or(false)
            || (name == "web_terminal" && self.web_terminal.require_reauth)
    }

    // -----------------------------------------------------------------------
    // 校验
    // -----------------------------------------------------------------------

    pub fn validate(&self) -> Result<(), String> {
        self.validate_with_vault(None)
    }

    pub fn validate_with_vault(&self, vault: Option<&crate::security::vault::Vault>) -> Result<(), String> {
        self.validate_with_vault_and_listeners(vault, &[])
    }

    pub fn validate_with_vault_and_listeners(
        &self,
        vault: Option<&crate::security::vault::Vault>,
        live_admin_listeners: &[SocketAddr],
    ) -> Result<(), String> {
        let s = &self.system;
        if !matches!(s.language.as_str(), "zh" | "en") {
            return Err(format!("system.language 仅支持 zh 或 en，当前值: {}", s.language));
        }
        if parse_tz_offset(&s.timezone_offset).is_none() {
            return Err(format!("system.timezone_offset 非法: {}", s.timezone_offset));
        }
        range("system.worker_threads", s.worker_threads as u64, 1, 8)?;
        range("system.log_ring_capacity", s.log_ring_capacity as u64, 50, 1000)?;
        range("system.global_max_conns", s.global_max_conns as u64, 64, 4096)?;

        let a = &self.admin;
        if a.listen_lan.is_empty() {
            return Err("admin.listen_lan 不能为空".into());
        }
        let mut all_admin_listeners: Vec<SocketAddr> = Vec::new();
        for l in &a.listen_lan {
            let addr: SocketAddr = l.parse().map_err(|_| format!("admin.listen_lan 非法地址: {}", l))?;
            if addr.ip().is_unspecified() {
                return Err("admin.listen_lan 禁止使用 0.0.0.0 或 [::]，请绑定局域网地址".into());
            }
            if addr.port() == 0 {
                return Err("admin.listen_lan 禁止使用 0 端口".into());
            }
            if !all_admin_listeners.contains(&addr) {
                all_admin_listeners.push(addr);
            }
        }
        for &addr in live_admin_listeners {
            if !all_admin_listeners.contains(&addr) {
                all_admin_listeners.push(addr);
            }
        }
        if crate::web::boundary::origin_authority(&a.canonical_origin).is_none() {
            return Err("admin.canonical_origin 必须以 https:// 开头".into());
        }
        if a.secret_path != "/" {
            if !a.secret_path.starts_with('/') || a.secret_path.len() < 9 {
                return Err("admin.secret_path 必须以 / 开头且长度 >= 8（或设为 \"/\"）".into());
            }
            if !a.secret_path[1..].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
                return Err("admin.secret_path 仅允许字母、数字、下划线与连字符".into());
            }
        }
        validate_username(&a.username)?;
        range("admin.session_ttl_secs", a.session_ttl_secs, 300, 86_400)?;
        if !a.password_login_enabled {
            if a.must_change_password {
                return Err("完成首次改密前不允许关闭密码登录".into());
            }
            let has_passkey = a.passkey_enabled && !a.passkeys.is_empty();
            if !has_passkey {
                return Err("至少启用并绑定 1 个通行密钥后才允许关闭密码登录".into());
            }
        }
        if a.passkeys.len() > 16 {
            return Err("通行密钥数量超过 16 个上限".into());
        }
        let mut pk_ids = Vec::new();
        for p in &a.passkeys {
            crate::security::webauthn::validate_passkey_entry(p)?;
            if pk_ids.contains(&&p.id) {
                return Err(format!("通行密钥 Credential ID 重复: {}", p.id));
            }
            pk_ids.push(&p.id);
        }
        if a.totp_enabled {
            if a.totp_secret.is_empty() {
                return Err("启用 TOTP 时必须先配置有效密钥".into());
            }
            if let Some(plain_secret) =
                reveal_for_validation(vault, "admin.totp_secret", "admin.totp_secret", &a.totp_secret)?
            {
                let decoded = crate::security::auth::base32_decode(&plain_secret)
                    .ok_or_else(|| "admin.totp_secret Base32 格式非法".to_string())?;
                if decoded.len() < 16 {
                    return Err("admin.totp_secret 解码后长度不足 16 字节".into());
                }
            }
        }
        if !a.docker_socket.is_empty() {
            validate_safe_abs_path("admin.docker_socket", &a.docker_socket)?;
            if a.docker_socket.ends_with('/') {
                return Err("admin.docker_socket 不能以 / 结尾".into());
            }
        }
        if !a.update_signing_public_key.trim().is_empty()
            && decode_ed25519_public_key(&a.update_signing_public_key).is_none()
        {
            return Err("admin.update_signing_public_key 必须为 32 字节的 hex 或 base64 编码 Ed25519 公钥".into());
        }
        if !a.tls_cert_path.is_empty() || !a.tls_key_path.is_empty() {
            if a.tls_cert_path.is_empty() || a.tls_key_path.is_empty() {
                return Err("admin.tls_cert_path 与 admin.tls_key_path 必须成对配置".into());
            }
            validate_safe_abs_path("admin.tls_cert_path", &a.tls_cert_path)?;
            validate_safe_abs_path("admin.tls_key_path", &a.tls_key_path)?;
            if a.tls_cert_path.ends_with('/') || a.tls_key_path.ends_with('/') {
                return Err("admin.tls_cert_path / admin.tls_key_path 必须指向具体文件".into());
            }
        }
        for orig in &a.extra_allowed_origins {
            if crate::web::boundary::origin_authority(orig).is_none() {
                return Err(format!("admin.extra_allowed_origins 非法 HTTPS Origin: {}", orig));
            }
        }

        let w = &self.web_terminal;
        range("web_terminal.idle_timeout_secs", w.idle_timeout_secs, 60, 3600)?;
        range("web_terminal.max_sessions", w.max_sessions as u64, 1, 10)?;
        if !matches!(w.shell.as_str(), "auto" | "bash" | "sh") {
            if !w.shell.starts_with('/') {
                return Err("web_terminal.shell 必须为 auto、bash、sh 或绝对路径".into());
            }
            validate_safe_abs_path("web_terminal.shell", &w.shell)?;
            if w.shell.ends_with('/') {
                return Err("web_terminal.shell 必须指向具体可执行文件".into());
            }
        }
        if !w.default_cwd.is_empty() {
            validate_safe_abs_path("web_terminal.default_cwd", &w.default_cwd)?;
        }

        let sec = &self.security;
        range("security.tls_handshake_timeout_secs", sec.tls_handshake_timeout_secs, 2, 30)?;
        range("security.http_header_timeout_secs", sec.http_header_timeout_secs, 3, 60)?;
        range("security.max_login_failures", sec.max_login_failures as u64, 3, 20)?;
        range("security.ban_duration_secs", sec.ban_duration_secs, 60, 86_400)?;

        let fw = &self.firewall;
        if !matches!(fw.backend.as_str(), "auto" | "nftables" | "iptables_legacy" | "iptables_nft") {
            return Err(format!("firewall.backend 非法: {}", fw.backend));
        }
        for i in fw.wan_interfaces.iter().chain(fw.lan_interfaces.iter()) {
            crate::firewall::validate_iface_name(i)?;
        }

        let m = &self.monitor;
        range("monitor.sample_interval_secs", m.sample_interval_secs, 1, 60)?;
        range("monitor.temp_alert_celsius", m.temp_alert_celsius as u64, 40, 125)?;
        range("monitor.top_processes", m.top_processes as u64, 1, 50)?;
        for i in &m.interfaces {
            crate::firewall::validate_iface_name(i)?;
        }
        if !m.thermal_path.is_empty() {
            validate_thermal_path(&m.thermal_path)?;
        }

        for (id, p) in &self.dns_providers {
            validate_name("dns_providers.<id>", id)?;
            if !matches!(p.provider.as_str(), "cloudflare" | "aliyun" | "dnspod") {
                return Err(format!("dns_providers.{}.provider 不支持: {}", id, p.provider));
            }
            range("happy_eyeballs_delay_ms", p.happy_eyeballs_delay_ms, 100, 2000)?;
            if !p.zone_name.is_empty() { validate_domain(&p.zone_name)?; }
            if !p.zone_id.is_empty() {
                if p.zone_name.is_empty() || p.zone_id.len() > 128 || !p.zone_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                    return Err("dns_providers.zone_id 需要合法 ID 与对应 zone_name".into());
                }
            }
        }

        let mut names = Vec::new();
        if self.ddns.len()>256 {return Err("DDNS 规则数超过 256 条上限".into());}
        for d in &self.ddns {
            validate_name("ddns.name", &d.name)?;
            unique(&mut names, "ddns", &d.name)?;
            validate_domain(&d.domain)?;
            range("ddns.reconcile_interval_secs", d.reconcile_interval_secs, 30, 86400)?;
            range("ddns.ttl", d.ttl as u64, 1, 86400)?;
            let ename = encode_secret_segment(&d.name);
            if d.provider != "custom_http" && !self.dns_providers.contains_key(&d.provider) {
                return Err(format!("ddns.{} 引用了不存在的 DNS 服务商账号 {}", d.name, d.provider));
            }
            if d.provider == "custom_http" && d.on_missing_public_ip == "delete_record" {
                return Err("custom_http 不支持隐式删除记录，请使用 keep_existing".into());
            }
            if d.provider == "custom_http" {
                if let Some(u) = reveal_for_validation(
                    vault,
                    &format!("ddns.{}.custom_http.url", ename),
                    &format!("ddns.{}.custom_http.url", d.name),
                    &d.custom_http.url,
                )? {
                    if !is_http_or_https_url(&u) {
                        return Err(format!("ddns.{} custom_http.url 非法", d.name));
                    }
                }
                for (hk, hv) in &d.custom_http.headers {
                    http::HeaderName::from_bytes(hk.as_bytes()).map_err(|_| format!("ddns.{} custom_http Header 名非法", d.name))?;
                    let ehk = encode_secret_segment(hk);
                    if let Some(pv) = reveal_for_validation(
                        vault,
                        &format!("ddns.{}.custom_http.headers.{}", ename, ehk),
                        &format!("ddns.{}.custom_http.headers.{}", d.name, hk),
                        hv,
                    )? {
                        http::HeaderValue::from_str(&pv).map_err(|_| format!("ddns.{} custom_http Header 值非法", d.name))?;
                    }
                }
            }
            if d.records.is_empty() || !d.records.iter().all(|r| r == "A" || r == "AAAA") {
                return Err(format!("ddns.{}.records 仅支持 A / AAAA", d.name));
            }
            if !matches!(d.on_missing_public_ip.as_str(), "keep_existing" | "delete_record") {
                return Err(format!("ddns.{}.on_missing_public_ip 非法", d.name));
            }
            if !matches!(d.line.as_str(), "default" | "telecom" | "unicom" | "mobile" | "oversea") {
                return Err(format!("ddns.{}.line 非法", d.name));
            }
            match &d.source {
                DdnsSource::Interface { name, preferred_subnet, .. } => {
                    crate::firewall::validate_iface_name(name)?;
                    if !preferred_subnet.is_empty() {
                        parse_cidr(preferred_subnet)?;
                    }
                }
                DdnsSource::PrefixAndIid { prefix_iface, iid } => {
                    crate::firewall::validate_iface_name(prefix_iface)?;
                    iid.parse::<std::net::Ipv6Addr>().map_err(|_| format!("ddns.{} iid 非法", d.name))?;
                }
                DdnsSource::NeighborMac { prefix_iface, mac } => {
                    crate::firewall::validate_iface_name(prefix_iface)?;
                    parse_mac(mac).ok_or_else(|| format!("ddns.{} mac 非法", d.name))?;
                }
                DdnsSource::ExternalUrl { url_v4, url_v6 } => {
                    if url_v4.is_empty() && url_v6.is_empty() {
                        return Err(format!("ddns.{} external_url 至少配置一个地址", d.name));
                    }
                    if !url_v4.is_empty() {
                        if let Some(u) = reveal_for_validation(
                            vault,
                            &format!("ddns.{}.source.url_v4", ename),
                            &format!("ddns.{}.source.url_v4", d.name),
                            url_v4,
                        )? {
                            if !is_http_or_https_url(&u) {
                                return Err(format!("ddns.{} external_url.url_v4 非法", d.name));
                            }
                        }
                    }
                    if !url_v6.is_empty() {
                        if let Some(u) = reveal_for_validation(
                            vault,
                            &format!("ddns.{}.source.url_v6", ename),
                            &format!("ddns.{}.source.url_v6", d.name),
                            url_v6,
                        )? {
                            if !is_http_or_https_url(&u) {
                                return Err(format!("ddns.{} external_url.url_v6 非法", d.name));
                            }
                        }
                    }
                }
                DdnsSource::CustomHttpExtract { url } => {
                    if let Some(u) = reveal_for_validation(
                        vault,
                        &format!("ddns.{}.source.url", ename),
                        &format!("ddns.{}.source.url", d.name),
                        url,
                    )? {
                        if !is_http_or_https_url(&u) {
                            return Err(format!("ddns.{} custom_http_extract.url 非法", d.name));
                        }
                    }
                }
            }
            if d.domain.starts_with("*.") && !d.split_dns_lan_ips.is_empty() {
                return Err(format!("ddns.{} Split DNS 不支持通配域名", d.name));
            }
            for ip in &d.split_dns_lan_ips {
                ip.parse::<IpAddr>().map_err(|_| format!("ddns.{} split_dns_lan_ips 非法 {}", d.name, ip))?;
            }
            if d.firewall_allow_tcp_ports.contains(&0) || d.firewall_allow_udp_ports.contains(&0) {
                return Err(format!("ddns.{} 防火墙放行端口不能为 0", d.name));
            }
        }

        let mut acme_domains: Vec<String> = Vec::new();
        if self.acme.len()>32 {return Err("ACME 规则数超过 32 条上限".into());}
        if self.acme.iter().filter(|entry|entry.enabled && entry.use_for_admin).count()>1 {return Err("最多允许一条 ACME 规则更新管理证书".into());}
        for a in &self.acme {
            validate_acme_domain(&a.domain)?;
            let dom_low = a.domain.to_ascii_lowercase();
            if acme_domains.contains(&dom_low) {
                return Err(format!("acme 名称重复: {}", a.domain));
            }
            acme_domains.push(dom_low);
            for e in &a.extra_domains {
                validate_acme_domain(e)?;
            }
            if !self.dns_providers.contains_key(&a.dns_provider) {
                return Err(format!("acme.{} 引用了不存在的 DNS 服务商账号 {}", a.domain, a.dns_provider));
            }
            range("acme.renew_before_days", a.renew_before_days as u64, 7, 60)?;
            range("acme.propagation_timeout_secs",a.propagation_timeout_secs,10,900)?;
            if a.extra_domains.len()>31 {return Err("每个 ACME 订单最多 32 个域名".into());}
            if a.deploy_hooks.len()>16 {return Err("每个 ACME 配置最多 16 个部署钩子".into());}
            if a.eab_kid.is_empty()!=a.eab_hmac_key.is_empty() {return Err("EAB kid 与 hmac_key 必须一起配置".into());}
            if crate::daemon::acme::resolve_directory(&a.directory_url).is_none() {
                return Err(format!("acme.{}.directory_url 非法", a.domain));
            }
            if !a.challenge_alias_domain.is_empty() {
                if a.challenge_alias_domain.contains('*') {
                    return Err(format!("acme.{}.challenge_alias_domain 不允许通配符", a.domain));
                }
                validate_acme_domain(a.challenge_alias_domain.strip_prefix("_acme-challenge.").unwrap_or(&a.challenge_alias_domain))?;
            }
            validate_safe_abs_dir("acme.cert_dir", &a.cert_dir)?;
            let edom = encode_secret_segment(&a.domain);
            for (hi, h) in a.deploy_hooks.iter().enumerate() {
                match h {
                    DeployHook::CopyToDir { dir } => validate_safe_abs_dir("acme.deploy_hooks.copy_to_dir", dir)?,
                    DeployHook::Webhook { url, include_private_key } => {
                        if let Some(plain_url) = reveal_for_validation(
                            vault,
                            &format!("acme.{}.deploy_hooks.{}.url", edom, hi),
                            &format!("acme.{}.deploy_hooks.{}.url", a.domain, hi),
                            url,
                        )? {
                            if *include_private_key {
                                if !plain_url.starts_with("https://") {
                                    return Err(format!("acme.{}: 携带私钥的 Webhook 必须使用 HTTPS", a.domain));
                                }
                            } else if !is_http_or_https_url(&plain_url) {
                                return Err(format!("acme.{}: Webhook URL 非法", a.domain));
                            }
                        }
                    }
                }
            }
        }

        if self.proxy_auth_users.len() > 64 {
            return Err("反向代理独立门禁账号数超过 64 个上限".into());
        }
        let mut gate_usernames: Vec<&str> = Vec::new();
        for u in &self.proxy_auth_users {
            validate_username(&u.username)
                .map_err(|e| format!("proxy_auth_users.{}: {}", u.username, e))?;
            unique(&mut gate_usernames, "proxy_auth_users", &u.username)?;
            range("proxy_auth_users.session_ttl_secs", u.session_ttl_secs, 300, 604_800)?;
            if u.note.chars().count() > 128 {
                return Err(format!("proxy_auth_users.{}.note 长度不能超过 128 字符", u.username));
            }
            if crate::security::auth::PasswordHash::parse(&u.password_hash).is_none() {
                return Err(format!("proxy_auth_users.{}.password_hash 格式非法或未设置密码", u.username));
            }
        }

        let mut admin_ports = self.admin_ports();
        for addr in &all_admin_listeners {
            if !admin_ports.contains(&addr.port()) {
                admin_ports.push(addr.port());
            }
        }
        let mut names = Vec::new();
        let mut used_ports: Vec<(u16, &'static str)> = Vec::new();
        for r in &self.reverse_proxy {
            validate_name("reverse_proxy.name", &r.name)?;
            unique(&mut names, "reverse_proxy", &r.name)?;
            validate_stack(&r.stack)?;
            if !matches!(r.listen_mode.as_str(), "tls_auto" | "http_redirect" | "http_plain") {
                return Err(format!(
                    "reverse_proxy.{}.listen_mode 非法: {}（仅支持 tls_auto / http_redirect / http_plain）",
                    r.name, r.listen_mode
                ));
            }
            if r.listen_port == 0 {
                return Err(format!("reverse_proxy.{} 禁止使用 0 端口", r.name));
            }
            if admin_ports.contains(&r.listen_port) {
                return Err(format!("安全底线拦截：reverse_proxy.{} 端口 {} 与管理端口冲突", r.name, r.listen_port));
            }
            if !r.bind_interface.is_empty() {
                crate::firewall::validate_iface_name(&r.bind_interface)?;
            }
            if r.bind_addresses.len() > 16 {
                return Err(format!("reverse_proxy.{}.bind_addresses 最多支持 16 个绑定地址", r.name));
            }
            let mut parsed_bind_addrs: Vec<IpAddr> = Vec::with_capacity(r.bind_addresses.len());
            for raw_addr in &r.bind_addresses {
                let ip: IpAddr = raw_addr
                    .trim()
                    .trim_matches(['[', ']'])
                    .parse()
                    .map_err(|_| format!("reverse_proxy.{}.bind_addresses 包含非法 IP: {}", r.name, raw_addr))?;
                let bad_bind = match ip {
                    IpAddr::V4(v4) => {
                        v4.is_multicast() || v4.is_broadcast() || (!v4.is_unspecified() && v4.octets()[0] == 0)
                    }
                    IpAddr::V6(v6) => v6.is_multicast(),
                };
                if bad_bind {
                    return Err(format!("reverse_proxy.{}.bind_addresses 不允许绑定地址: {}", r.name, raw_addr));
                }
                if r.stack == "ipv4_only" && ip.is_ipv6() {
                    return Err(format!(
                        "reverse_proxy.{} 协议栈为 ipv4_only，bind_addresses 不能包含 IPv6 地址 {}",
                        r.name, raw_addr
                    ));
                }
                if r.stack == "ipv6_only" && ip.is_ipv4() {
                    return Err(format!(
                        "reverse_proxy.{} 协议栈为 ipv6_only，bind_addresses 不能包含 IPv4 地址 {}",
                        r.name, raw_addr
                    ));
                }
                if parsed_bind_addrs.contains(&ip) {
                    return Err(format!("reverse_proxy.{}.bind_addresses 包含重复地址: {}", r.name, raw_addr));
                }
                parsed_bind_addrs.push(ip);
            }
            if r.listen_mode == "http_plain" {
                if r.open_wan_firewall {
                    return Err(format!(
                        "安全底线拦截：reverse_proxy.{} 处于 http_plain 明文模式，仅限局域网/私网使用，禁止自动开放 WAN 防火墙",
                        r.name
                    ));
                }
                if r.http_redirect_port != 0 {
                    return Err(format!(
                        "reverse_proxy.{} 处于 http_plain 模式，不能同时配置伴生 http_redirect_port",
                        r.name
                    ));
                }
                if r.rules.iter().any(|rule| rule.enabled && rule.auth_gate) {
                    return Err(format!(
                        "安全底线拦截：reverse_proxy.{} 处于 http_plain 明文模式，禁止启用认证门禁 (auth_gate) 以防凭据明文传输",
                        r.name
                    ));
                }
            }
            if r.listen_mode == "http_redirect" && r.http_redirect_port != 0 {
                return Err(format!(
                    "reverse_proxy.{} 处于 http_redirect 模式，无需再配置伴生 http_redirect_port",
                    r.name
                ));
            }
            if r.http_redirect_port != 0 {
                if r.http_redirect_port == r.listen_port {
                    return Err(format!(
                        "reverse_proxy.{}.http_redirect_port ({}) 不能与主 listen_port 相同",
                        r.name, r.http_redirect_port
                    ));
                }
                if admin_ports.contains(&r.http_redirect_port) {
                    return Err(format!(
                        "安全底线拦截：reverse_proxy.{} 伴生端口 {} 与管理端口冲突",
                        r.name, r.http_redirect_port
                    ));
                }
            }
            let check_wan_web_bind_scope = |port: u16| -> Result<(), String> {
                if crate::firewall::WEB_GATEWAY_PORTS.contains(&port) {
                    if !r.bind_interface.is_empty()
                        && !self.firewall.wan_interfaces.iter().any(|w| w == &r.bind_interface)
                    {
                        return Err(format!(
                            "安全底线拦截：reverse_proxy.{} 绑定在非 WAN 网卡 {} 上时禁止自动开放 WAN {} 端口（防止暴露本机其他服务），请关闭 open_wan_firewall 或清空 bind_interface",
                            r.name, r.bind_interface, port
                        ));
                    }
                    if !parsed_bind_addrs.is_empty()
                        && parsed_bind_addrs.iter().all(|ip| is_non_wan_bind_ip(*ip))
                    {
                        return Err(format!(
                            "安全底线拦截：reverse_proxy.{} 仅绑定内网/回环地址时禁止自动开放 WAN {} 端口，请关闭 open_wan_firewall 或包含通配/公网绑定地址",
                            r.name, port
                        ));
                    }
                }
                Ok(())
            };
            if r.open_wan_firewall {
                crate::firewall::validate_wan_input_ports_for_module(
                    r.listen_port,
                    &admin_ports,
                    "wan",
                    "reverse_proxy",
                    self.firewall.allow_wan_web_ports,
                )?;
                check_wan_web_bind_scope(r.listen_port)?;
                if r.http_redirect_port != 0 {
                    crate::firewall::validate_wan_input_ports_for_module(
                        r.http_redirect_port,
                        &admin_ports,
                        "wan",
                        "reverse_proxy",
                        self.firewall.allow_wan_web_ports,
                    )?;
                    check_wan_web_bind_scope(r.http_redirect_port)?;
                }
            }
            range("reverse_proxy.max_concurrent_conns", r.max_concurrent_conns as u64, 1, 4096)?;
            if r.enabled {
                if used_ports.iter().any(|(p, k)| *p == r.listen_port && *k == "tcp") {
                    return Err(format!("端口冲突: {}", r.listen_port));
                }
                used_ports.push((r.listen_port, "tcp"));
                if r.http_redirect_port != 0 {
                    if used_ports.iter().any(|(p, k)| *p == r.http_redirect_port && *k == "tcp") {
                        return Err(format!("伴生 HTTP 跳转端口冲突: {}", r.http_redirect_port));
                    }
                    used_ports.push((r.http_redirect_port, "tcp"));
                }
            }
            for (ri, rule) in r.rules.iter().enumerate() {
                validate_rule(&r.name, ri, rule, vault, &all_admin_listeners)
                    .map_err(|e| format!("reverse_proxy.{} 规则 {}: {}", r.name, rule.host, e))?;
            }
        }

        let mut names = Vec::new();
        for p in &self.port_forwards {
            validate_name("port_forwards.name", &p.name)?;
            unique(&mut names, "port_forwards", &p.name)?;
            validate_stack(&p.stack)?;
            if !matches!(p.proto.as_str(), "tcp" | "udp" | "tcp_udp") {
                return Err(format!("port_forwards.{}.proto 非法", p.name));
            }
            if !matches!(p.engine.as_str(), "userspace_splice" | "kernel_dnat") {
                return Err(format!("port_forwards.{}.engine 非法", p.name));
            }
            if p.listen_port == 0 {
                return Err(format!("port_forwards.{} 禁止使用 0 端口", p.name));
            }
            if admin_ports.contains(&p.listen_port) {
                return Err(format!("安全底线拦截：port_forwards.{} 端口 {} 与管理端口冲突", p.name, p.listen_port));
            }
            if !matches!(p.load_balance.as_str(), "failover" | "round_robin") {
                return Err(format!("port_forwards.{}.load_balance 非法", p.name));
            }
            if !matches!(p.send_proxy_protocol.as_str(), "none" | "v1" | "v2") {
                return Err(format!("port_forwards.{}.send_proxy_protocol 非法", p.name));
            }
            let targets = p.effective_targets();
            if targets.is_empty() {
                return Err(format!("port_forwards.{} 至少需要一个目标地址", p.name));
            }
            // VANE-H01: 仅当 userspace_splice 且未放行 WAN 且明确绑定到 firewall.lan_interfaces 中的网卡时才视为仅 LAN 绑定
            let lan_bound_only = p.engine == "userspace_splice"
                && !p.open_wan_firewall
                && !p.bind_interface.is_empty()
                && self.firewall.lan_interfaces.iter().any(|iface| iface == &p.bind_interface);
            let wan_exposed = p.open_wan_firewall || p.engine == "kernel_dnat" || !lan_bound_only;
            let mut parsed = Vec::new();
            for t in &targets {
                let a: SocketAddr = t.parse().map_err(|_| format!("port_forwards.{} 目标地址非法 {}", p.name, t))?;
                if a.port() == 0 {
                    return Err(format!("port_forwards.{} 目标端口不能为 0", p.name));
                }
                if p.engine == "kernel_dnat" {
                    let norm = match a.ip() {
                        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
                        other => other,
                    };
                    if norm.is_loopback() || norm.is_unspecified() {
                        return Err(format!(
                            "port_forwards.{}: 安全与协议拦截：kernel_dnat 目标不能为环回或未指定地址 ({})",
                            p.name, a
                        ));
                    }
                }
                crate::firewall::validate_forward_target_safety_strict(
                    a.ip(),
                    a.port(),
                    wan_exposed,
                    lan_bound_only,
                    &all_admin_listeners,
                )
                .map_err(|e| format!("port_forwards.{}: {}", p.name, e))?;
                parsed.push(a);
            }
            if p.engine == "kernel_dnat" {
                if p.send_proxy_protocol != "none" || !p.allowed_cidrs.is_empty() || targets.len() > 1 {
                    return Err(format!(
                        "port_forwards.{}: kernel_dnat 仅支持单目标、无 Proxy Protocol / CIDR 策略的同栈纯转发",
                        p.name
                    ));
                }
                let t = parsed[0];
                if (p.stack == "ipv4_only" && !t.is_ipv4()) || (p.stack == "ipv6_only" && !t.is_ipv6()) || p.stack == "dual" {
                    return Err(format!("port_forwards.{}: kernel_dnat 需要 stack 与目标地址同协议族（不支持 dual 跨栈）", p.name));
                }
            }
            // 用户态放行 WAN 或 kernel_dnat（始终下发 WAN 规则）均受 WAN 端口安全基线校验
            if p.open_wan_firewall || p.engine == "kernel_dnat" {
                crate::firewall::validate_wan_input_ports(p.listen_port, &admin_ports, "wan")?;
            }
            if !p.bind_interface.is_empty() {
                crate::firewall::validate_iface_name(&p.bind_interface)?;
            }
            if !p.source_ip.is_empty() {
                p.source_ip.parse::<IpAddr>().map_err(|_| format!("port_forwards.{}.source_ip 非法", p.name))?;
            }
            for c in &p.allowed_cidrs {
                parse_cidr(c)?;
            }
            if !p.allowed_time_window.is_empty() {
                parse_time_window(&p.allowed_time_window)?;
            }
            range("port_forwards.tcp_idle_timeout_secs", p.tcp_idle_timeout_secs, 5, 86_400)?;
            range("port_forwards.udp_session_timeout_secs", p.udp_session_timeout_secs, 10, 600)?;
            range("port_forwards.max_concurrent_conns", p.max_concurrent_conns as u64, 1, 4096)?;
            if p.enabled {
                for kind in proto_kinds(&p.proto) {
                    if used_ports.iter().any(|(port, k)| *port == p.listen_port && *k == kind) {
                        return Err(format!("端口冲突: {}/{}", p.listen_port, kind));
                    }
                    used_ports.push((p.listen_port, kind));
                }
            }
        }

        let mut names = Vec::new();
        for s in &self.stun {
            validate_name("stun.name", &s.name)?;
            unique(&mut names, "stun", &s.name)?;
            if !matches!(s.proto.as_str(), "udp" | "tcp") {
                return Err(format!("stun.{}.proto 非法", s.name));
            }
            let servers = s.servers();
            if servers.is_empty() {
                return Err(format!("stun.{} 至少配置一个 STUN 服务器", s.name));
            }
            for srv in &servers {
                validate_stun_server(srv).map_err(|e| format!("stun.{}: {}", s.name, e))?;
            }
            range("stun.keepalive_secs", s.keepalive_secs, 5, 3600)?;
            if !s.webhook_url.is_empty() {
                let ename = encode_secret_segment(&s.name);
                if let Some(u) = reveal_for_validation(
                    vault,
                    &format!("stun.{}.webhook_url", ename),
                    &format!("stun.{}.webhook_url", s.name),
                    &s.webhook_url,
                )? {
                    if !u.is_empty() && !is_http_or_https_url(&u) {
                        return Err(format!("stun.{}.webhook_url 非法", s.name));
                    }
                }
            }
            if let Some(ref cf) = s.on_change_cloudflare_redirect {
                for (field, val) in [("zone_id", &cf.zone_id), ("ruleset_id", &cf.ruleset_id), ("rule_id", &cf.rule_id)] {
                    if val.is_empty() || val.len() > 64 || !val.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
                        return Err(format!("stun.{}.on_change_cloudflare_redirect.{} 非法", s.name, field));
                    }
                }
                if cf.api_token.is_empty() {
                    return Err(format!("stun.{}.on_change_cloudflare_redirect.api_token 不能为空", s.name));
                }
                validate_domain(&cf.source_host)
                    .map_err(|e| format!("stun.{}.on_change_cloudflare_redirect.source_host: {}", s.name, e))?;
                if !matches!(cf.status_code, 301 | 302 | 307 | 308) {
                    return Err(format!("stun.{}.on_change_cloudflare_redirect.status_code 仅支持 301/302/307/308", s.name));
                }
            }
        }

        let mut names = Vec::new();
        for c in &self.cron {
            validate_name("cron.name", &c.name)?;
            unique(&mut names, "cron", &c.name)?;
            crate::daemon::cron::CronSchedule::parse(&c.schedule).map_err(|e| format!("cron.{}: {}", c.name, e))?;
            range("cron.timeout_secs", c.timeout_secs, 1, 86_400)?;
            let ename = encode_secret_segment(&c.name);
            match &c.action {
                CronAction::Exec { program, cwd, .. } => {
                    if !self.admin.allow_cron_exec && c.enabled {
                        return Err(format!(
                            "cron.{}: 未启用 admin.allow_cron_exec 时禁止启用 exec 计划任务",
                            c.name
                        ));
                    }
                    validate_safe_abs_path(&format!("cron.{}.exec.program", c.name), program)?;
                    if program.ends_with('/') {
                        return Err(format!("cron.{}.exec.program 必须指向可执行文件", c.name));
                    }
                    if !cwd.is_empty() {
                        validate_safe_abs_path(&format!("cron.{}.exec.cwd", c.name), cwd)?;
                    }
                }
                CronAction::RuleToggle { target_kind, .. } => {
                    if !matches!(target_kind.as_str(), "port_forward" | "reverse_proxy") {
                        return Err(format!("cron.{}: rule_toggle.target_kind 非法", c.name));
                    }
                }
                CronAction::HttpRequest { method, url, headers, .. } => {
                    let m = method.trim();
                    if !m.is_empty() && !matches!(m.to_ascii_uppercase().as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD") {
                        return Err(format!("cron.{}: http_request.method 非法", c.name));
                    }
                    if let Some(u) = reveal_for_validation(
                        vault,
                        &format!("cron.{}.action.url", ename),
                        &format!("cron.{}.action.url", c.name),
                        url,
                    )? {
                        if !is_http_or_https_url(&u) {
                            return Err(format!("cron.{}: http_request.url 非法", c.name));
                        }
                    }
                    for (hk, hv) in headers {
                        http::HeaderName::from_bytes(hk.as_bytes()).map_err(|_| format!("cron.{}: Header 名非法", c.name))?;
                        let ehk = encode_secret_segment(hk);
                        if let Some(pv) = reveal_for_validation(
                            vault,
                            &format!("cron.{}.action.headers.{}", ename, ehk),
                            &format!("cron.{}.action.headers.{}", c.name, hk),
                            hv,
                        )? {
                            http::HeaderValue::from_str(&pv).map_err(|_| format!("cron.{}: Header 值非法", c.name))?;
                        }
                    }
                }
                _ => {}
            }
        }

        let mut names = Vec::new();
        for n in &self.notifications {
            validate_name("notifications.name", &n.name)?;
            unique(&mut names, "notifications", &n.name)?;
            let ename = encode_secret_segment(&n.name);
            if !matches!(
                n.provider.as_str(),
                "webhook" | "bark" | "telegram" | "wecom" | "feishu" | "dingtalk" | "ntfy" | "gotify"
            ) {
                return Err(format!("notifications.{}.provider 不支持: {}", n.name, n.provider));
            }
            if !matches!(n.min_severity.as_str(), "debug" | "info" | "warn" | "warning" | "error" | "critical") {
                return Err(format!("notifications.{}.min_severity 非法: {}", n.name, n.min_severity));
            }
            if !n.method.is_empty() && !matches!(n.method.as_str(), "GET" | "POST" | "PUT" | "PATCH") {
                return Err(format!("notifications.{}.method 非法: {}", n.name, n.method));
            }
            if !n.url.is_empty() {
                if let Some(u) = reveal_for_validation(
                    vault,
                    &format!("notifications.{}.url", ename),
                    &format!("notifications.{}.url", n.name),
                    &n.url,
                )? {
                    if !u.is_empty() && !is_http_or_https_url(&u) {
                        return Err(format!("notifications.{}.url 非法", n.name));
                    }
                }
            }
            for (hk, hv) in &n.headers {
                http::HeaderName::from_bytes(hk.as_bytes()).map_err(|_| format!("notifications.{}.headers 名非法", n.name))?;
                let ehk = encode_secret_segment(hk);
                if let Some(pv) = reveal_for_validation(
                    vault,
                    &format!("notifications.{}.headers.{}", ename, ehk),
                    &format!("notifications.{}.headers.{}", n.name, hk),
                    hv,
                )? {
                    http::HeaderValue::from_str(&pv).map_err(|_| format!("notifications.{}.headers 值非法", n.name))?;
                }
            }
            if !n.body_template.is_empty() && n.body_template != UNCHANGED_SENTINEL {
                if let Some(plain_tpl) = reveal_for_validation(
                    vault,
                    &format!("notifications.{}.body_template", ename),
                    &format!("notifications.{}.body_template", n.name),
                    &n.body_template,
                )? {
                    if !plain_tpl.is_empty() && serde_json::from_str::<serde_json::Value>(&plain_tpl).is_err() {
                        return Err(format!("notifications.{}.body_template 必须是合法 JSON", n.name));
                    }
                }
            }
        }

        range("update.check_interval_hours", self.update.check_interval_hours, 1, 168)?;
        crate::daemon::updater::validate_github_repo(&self.update.repo)?;
        Ok(())
    }
}

fn proto_kinds(p: &str) -> Vec<&'static str> {
    match p {
        "tcp" => vec!["tcp"],
        "udp" => vec!["udp"],
        _ => vec!["tcp", "udp"],
    }
}

/// 判定绑定 IP 是否为非公网（仅回环/私网/CGNAT/链路本地/ULA）地址；0.0.0.0 与 :: 通配地址视为覆盖 WAN，返回 false
pub fn is_non_wan_bind_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() {
                return false;
            }
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64; // 100.64.0.0/10 (Tailscale / CGNAT)
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || is_cgnat
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                return false;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_wan_bind_ip(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00; // fc00::/7
            let is_ll = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
            v6.is_loopback() || is_ula || is_ll
        }
    }
}

fn reveal_for_validation(
    vault: Option<&crate::security::vault::Vault>,
    field_path: &str,
    legacy_field_path: &str,
    raw: &str,
) -> Result<Option<String>, String> {
    if !crate::security::vault::is_sealed_value(raw) {
        return Ok(Some(raw.to_string()));
    }
    match vault {
        Some(v) => v
            .open_with_legacy(field_path, Some(legacy_field_path), raw)
            .map(|sb| Some(sb.expose_str().to_string())),
        None => Ok(None),
    }
}

fn is_http_or_https_url(url: &str) -> bool {
    url.starts_with("http://") || url.starts_with("https://")
}

fn validate_safe_abs_path(field: &str, p: &str) -> Result<(), String> {
    if !p.starts_with('/')
        || p.contains('\0')
        || p.contains('\r')
        || p.contains('\n')
        || p.contains("//")
        || p.split('/').any(|seg| seg == ".." || seg == ".")
    {
        return Err(format!("{} 必须为不含 .、.. 或 // 的规范绝对路径", field));
    }
    Ok(())
}

fn validate_safe_abs_dir(field: &str, p: &str) -> Result<(), String> {
    validate_safe_abs_path(field, p)?;
    let trimmed = p.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(format!("{} 不能指向系统根目录: {}", field, p));
    }
    const FORBIDDEN_PREFIXES: &[&str] = &[
        "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64",
        "/proc", "/sys", "/dev", "/boot", "/run", "/root", "/var/run",
    ];
    for prefix in FORBIDDEN_PREFIXES {
        if trimmed == *prefix
            || (trimmed.starts_with(prefix) && trimmed.as_bytes().get(prefix.len()) == Some(&b'/'))
        {
            return Err(format!("{} 不能指向系统关键目录或其子目录: {}", field, p));
        }
    }
    Ok(())
}

fn validate_thermal_path(p: &str) -> Result<(), String> {
    validate_safe_abs_path("monitor.thermal_path", p)?;
    if !(p.starts_with("/sys/class/thermal/")
        || p.starts_with("/sys/class/hwmon/")
        || p.starts_with("/sys/devices/"))
    {
        return Err("monitor.thermal_path 必须位于 /sys/class/thermal/、/sys/class/hwmon/ 或 /sys/devices/ 下".into());
    }
    Ok(())
}

fn validate_stun_server(s: &str) -> Result<(), String> {
    if let Ok(sock) = s.parse::<SocketAddr>() {
        if sock.port() == 0 || sock.ip().is_unspecified() || sock.ip().is_loopback() {
            return Err(format!("STUN 服务器地址非法: {}", s));
        }
        return Ok(());
    }
    let Some((host, port_s)) = s.rsplit_once(':') else {
        return Err(format!("STUN 服务器必须为 host:port 格式: {}", s));
    };
    let port: u16 = port_s.parse().map_err(|_| format!("STUN 服务器端口非法: {}", s))?;
    if port == 0 {
        return Err(format!("STUN 服务器端口不能为 0: {}", s));
    }
    let clean_host = host.trim_matches(['[', ']']);
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        if ip.is_unspecified() || ip.is_loopback() {
            return Err(format!("STUN 服务器地址非法: {}", s));
        }
        return Ok(());
    }
    if clean_host.contains('*') {
        return Err(format!("STUN 服务器不允许通配域名: {}", s));
    }
    validate_domain(clean_host)
}

fn is_non_canonical_numeric_ipv4(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    let is_num_part = |p: &str| -> bool {
        if p.is_empty() {
            return false;
        }
        if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            p.bytes().all(|b| b.is_ascii_digit())
        }
    };
    parts.iter().all(|p| is_num_part(p))
}

fn validate_rule(
    rp_name: &str,
    rule_idx: usize,
    r: &ReverseProxyRule,
    vault: Option<&crate::security::vault::Vault>,
    admin_listeners: &[SocketAddr],
) -> Result<(), String> {
    validate_domain(&r.host)?;
    if !r.path_prefix.starts_with('/')
        || r.path_prefix.contains("//")
        || r.path_prefix.contains('\\')
        || r.path_prefix.contains('?')
        || r.path_prefix.contains('#')
        || r.path_prefix.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || r.path_prefix.split('/').any(|seg| seg == ".." || seg == ".")
    {
        return Err("path_prefix 必须为以 / 开头的规范路径（禁止 .. / // / 查询串 / 空白）".into());
    }
    match r.mode.as_str() {
        "proxy" => {
            let uri: http::Uri = r.upstream.parse().map_err(|_| "upstream URL 无效")?;
            if !matches!(uri.scheme_str(), Some("http") | Some("https"))
                || uri.authority().is_none_or(|value| value.as_str().contains('@'))
                || r.upstream.contains('#')
                || uri.port_u16() == Some(0)
            {
                return Err("upstream 必须为有效 HTTP/HTTPS URL，不能包含用户信息、fragment 或 0 端口".into());
            }
            if let Some(auth) = uri.authority() {
                let default_port = if uri.scheme_str() == Some("https") { 443 } else { 80 };
                let port = auth.port_u16().unwrap_or(default_port);
                let raw_host = auth.host().trim_matches(['[', ']']);
                if raw_host.contains('%') {
                    return Err("upstream 主机名禁止包含非法字符或 zone id".into());
                }
                let trimmed_host = raw_host.trim_end_matches('.');
                if trimmed_host.is_empty() || trimmed_host.starts_with('.') || trimmed_host.contains("..") {
                    return Err("upstream 主机名非法".into());
                }
                if let Ok(ip) = trimmed_host.parse::<IpAddr>() {
                    if raw_host != trimmed_host {
                        return Err("upstream 禁止在字面 IP 后追加尾点".into());
                    }
                    crate::firewall::validate_forward_target_safety_strict(
                        ip,
                        port,
                        true,
                        false,
                        admin_listeners,
                    )?;
                } else if trimmed_host.eq_ignore_ascii_case("localhost")
                    || trimmed_host.to_ascii_lowercase().ends_with(".localhost")
                {
                    crate::firewall::validate_forward_target_safety_strict(
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        port,
                        true,
                        false,
                        admin_listeners,
                    )?;
                    crate::firewall::validate_forward_target_safety_strict(
                        IpAddr::V6(Ipv6Addr::LOCALHOST),
                        port,
                        true,
                        false,
                        admin_listeners,
                    )?;
                } else if is_non_canonical_numeric_ipv4(trimmed_host) {
                    return Err(format!("upstream 禁止使用非规范数值 IPv4 主机名: {}", raw_host));
                }
            }
        }
        "redirect" => {
            if r.redirect_url.is_empty() {
                return Err("redirect 模式需要 redirect_url".into());
            }
            let ok_scheme = r.redirect_url.starts_with("http://")
                || r.redirect_url.starts_with("https://")
                || (r.redirect_url.starts_with('/') && !r.redirect_url.starts_with("//"));
            if !ok_scheme {
                return Err("redirect_url 必须以 http://、https:// 或单斜杠 / 开头".into());
            }
            http::HeaderValue::from_str(&r.redirect_url).map_err(|_| "redirect_url 包含非法 Header 字符")?;
            if !matches!(r.redirect_code, 301 | 302 | 307 | 308) {
                return Err("redirect_code 仅支持 301/302/307/308".into());
            }
        }
        "static" => {
            if !(100..=599).contains(&r.static_status) {
                return Err("static_status 非法".into());
            }
        }
        _ => return Err(format!("mode 非法: {}", r.mode)),
    }
    if !matches!(r.upstream_tls_mode.as_str(), "strict" | "pinned_sha256" | "insecure_skip_verify") {
        return Err("upstream_tls_mode 非法".into());
    }
    if r.upstream_tls_mode == "pinned_sha256" {
        let hex = r.upstream_cert_sha256.replace(':', "");
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("upstream_cert_sha256 需要 64 位十六进制 SHA-256 指纹".into());
        }
    }
    if !r.upstream_sni.is_empty() {
        if r.upstream_sni.contains('*') {
            return Err("upstream_sni 不允许通配符".into());
        }
        validate_domain(&r.upstream_sni).map_err(|_| format!("upstream_sni 域名非法: {}", r.upstream_sni))?;
    }
    if r.auth_gate_users.len() > 64 {
        return Err("auth_gate_users 授权账号数超过 64 个上限".into());
    }
    let mut allowed_users: Vec<&str> = Vec::new();
    for u in &r.auth_gate_users {
        validate_username(u).map_err(|e| format!("auth_gate_users.{}: {}", u, e))?;
        unique(&mut allowed_users, "auth_gate_users", u)?;
    }
    for c in r.allowed_cidrs.iter().chain(r.denied_cidrs.iter()) {
        parse_cidr(c)?;
    }
    let erp = encode_secret_segment(rp_name);
    for (k, v) in &r.request_headers_set {
        http::HeaderName::from_bytes(k.as_bytes()).map_err(|_| format!("Header 名非法: {}", k))?;
        if crate::net::reverse_proxy::HOP_BY_HOP_HEADERS.contains(&k.to_ascii_lowercase().as_str())
            || k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("host")
        {
            return Err("自定义 Header 不能覆盖协议控制字段，Host 请使用 upstream_host_header".into());
        }
        let ek = encode_secret_segment(k);
        let field_path = format!("reverse_proxy.{}.rules.{}.request_headers_set.{}", erp, rule_idx, ek);
        let legacy_path = format!("reverse_proxy.{}.rules.{}.request_headers_set.{}", rp_name, rule_idx, k);
        if let Some(plain) = reveal_for_validation(vault, &field_path, &legacy_path, v)? {
            http::HeaderValue::from_str(&plain).map_err(|_| format!("Header 值非法: {}", k))?;
        }
    }
    for (k, v) in &r.response_headers_set {
        http::HeaderName::from_bytes(k.as_bytes()).map_err(|_| format!("Header 名非法: {}", k))?;
        if crate::net::reverse_proxy::HOP_BY_HOP_HEADERS.contains(&k.to_ascii_lowercase().as_str())
            || k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("host")
        {
            return Err("自定义 Header 不能覆盖协议控制字段，Host 请使用 upstream_host_header".into());
        }
        http::HeaderValue::from_str(v).map_err(|_| format!("Header 值非法: {}", k))?;
    }
    for key in r.request_headers_remove.iter().chain(r.response_headers_remove.iter()) {
        http::HeaderName::from_bytes(key.as_bytes()).map_err(|_| "待移除 Header 名非法")?;
        if key.eq_ignore_ascii_case("host") || key.eq_ignore_ascii_case("content-length") {
            return Err("禁止移除 Host 或 Content-Length 协议关键头".into());
        }
    }
    if !r.upstream_host_header.is_empty() {
        http::HeaderValue::from_str(&r.upstream_host_header).map_err(|_| "upstream_host_header 非法")?;
    }
    http::HeaderValue::from_str(&r.static_content_type).map_err(|_| "static_content_type 非法")?;
    if r.read_timeout_secs == 0 || r.read_timeout_secs > 86_400 {
        return Err("read_timeout_secs 范围 1 ~ 86400".into());
    }
    Ok(())
}

fn range(name: &str, v: u64, lo: u64, hi: u64) -> Result<(), String> {
    if v < lo || v > hi {
        Err(format!("{} = {} 超出允许范围 {} ~ {}", name, v, lo, hi))
    } else {
        Ok(())
    }
}

fn unique<'a>(names: &mut Vec<&'a str>, kind: &str, n: &'a str) -> Result<(), String> {
    if names.contains(&n) {
        return Err(format!("{} 名称重复: {}", kind, n));
    }
    names.push(n);
    Ok(())
}

pub fn validate_stack(s: &str) -> Result<(), String> {
    match s {
        "dual" | "ipv4_only" | "ipv6_only" => Ok(()),
        _ => Err(format!("stack 非法: {}（仅支持 dual / ipv4_only / ipv6_only）", s)),
    }
}

pub fn validate_name(field: &str, n: &str) -> Result<(), String> {
    if n.is_empty() || n.len() > 64 || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.') {
        return Err(format!("{} 非法: \"{}\"（仅允许 1~64 位字母/数字/_-.）", field, n));
    }
    Ok(())
}

pub fn validate_username(n: &str) -> Result<(), String> {
    if n.len() < 3 || n.len() > 32 || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.') {
        return Err("用户名需为 3~32 位字母、数字或 _-.".into());
    }
    Ok(())
}

pub fn validate_domain(d: &str) -> Result<(), String> {
    let body = d.strip_prefix("*.").unwrap_or(d);
    if body.is_empty() || body.len() > 253 {
        return Err(format!("域名非法: {}", d));
    }
    for label in body.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!("域名非法: {}", d));
        }
    }
    Ok(())
}

/// ACME 域名校验：除满足 validate_domain 外，强制至少包含两级标签（拒绝 ssl / localhost 等单标签名）
pub fn validate_acme_domain(d: &str) -> Result<(), String> {
    validate_domain(d)?;
    let body = d.strip_prefix("*.").unwrap_or(d);
    if !body.contains('.') {
        return Err(format!("ACME 域名必须包含至少两级标签: {}", d));
    }
    Ok(())
}

/// 解析 CIDR（不带前缀长度时视为单地址）
pub fn parse_cidr(s: &str) -> Result<(IpAddr, u8), String> {
    let (ip_s, len_s) = match s.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    let ip: IpAddr = ip_s.trim().parse().map_err(|_| format!("CIDR 非法: {}", s))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let len = match len_s {
        Some(l) => l.trim().parse::<u8>().map_err(|_| format!("CIDR 非法: {}", s))?,
        None => max,
    };
    if len > max {
        return Err(format!("CIDR 前缀长度非法: {}", s));
    }
    Ok((ip, len))
}

pub fn cidr_contains(cidr: &(IpAddr, u8), ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    match (cidr.0, ip) {
        (IpAddr::V4(n), IpAddr::V4(a)) => {
            let len = cidr.1 as u32;
            if len == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - len);
            (u32::from(n) & mask) == (u32::from(a) & mask)
        }
        (IpAddr::V6(n), IpAddr::V6(a)) => {
            let len = cidr.1 as u32;
            if len == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - len);
            (u128::from(n) & mask) == (u128::from(a) & mask)
        }
        _ => false,
    }
}

pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split(|c| c == ':' || c == '-').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

/// 解析 "HH:MM-HH:MM" 时间窗，返回 (起始分钟, 结束分钟)，支持跨午夜
pub fn parse_time_window(s: &str) -> Result<(u32, u32), String> {
    let (a, b) = s.split_once('-').ok_or_else(|| format!("时间窗格式非法: {}", s))?;
    let p = |x: &str| -> Result<u32, String> {
        let (h, m) = x.trim().split_once(':').ok_or_else(|| format!("时间格式非法: {}", x))?;
        let h: u32 = h.parse().map_err(|_| format!("时间格式非法: {}", x))?;
        let m: u32 = m.parse().map_err(|_| format!("时间格式非法: {}", x))?;
        if h > 23 || m > 59 {
            return Err(format!("时间越界: {}", x));
        }
        Ok(h * 60 + m)
    };
    Ok((p(a)?, p(b)?))
}

pub fn time_window_contains(window: (u32, u32), minute_of_day: u32) -> bool {
    let (s, e) = window;
    if s <= e {
        minute_of_day >= s && minute_of_day < e
    } else {
        minute_of_day >= s || minute_of_day < e
    }
}

/// 解析时区偏移："UTC" / "Z" / "+08:00" / "-0530" / "auto"
pub fn parse_tz_offset(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.eq_ignore_ascii_case("utc") || s == "Z" || s.is_empty() {
        return Some(0);
    }
    if s.eq_ignore_ascii_case("auto") {
        return Some(detect_system_tz_offset());
    }
    let (sign, rest) = match s.as_bytes().first()? {
        b'+' => (1, &s[1..]),
        b'-' => (-1, &s[1..]),
        _ => return None,
    };
    let (h, m) = if let Some((h, m)) = rest.split_once(':') {
        (h, m)
    } else if rest.len() == 4 && rest.is_ascii() {
        (&rest[..2], &rest[2..])
    } else {
        (rest, "0")
    };
    let h: i64 = h.parse().ok()?;
    let m: i64 = m.parse().ok()?;
    if h > 14 || m > 59 {
        return None;
    }
    Some(sign * (h * 3600 + m * 60))
}

/// 读取 /etc/TZ（OpenWrt POSIX TZ，例如 "CST-8"）或 TZ 环境变量解析偏移，失败回退 UTC
fn detect_system_tz_offset() -> i64 {
    if let Ok(tz) = fs::read_to_string("/etc/TZ") {
        if let Some(off) = parse_posix_tz(tz.trim()) {
            return off;
        }
    }
    if let Ok(tz) = std::env::var("TZ") {
        if let Some(off) = parse_posix_tz(tz.trim()) {
            return off;
        }
    }
    0
}

/// POSIX TZ 偏移符号与 UTC 相反："CST-8" => +8h
pub fn parse_posix_tz(tz: &str) -> Option<i64> {
    let start = tz.find(|c: char| c == '+' || c == '-' || c.is_ascii_digit())?;
    let rest = &tz[start..];
    let (sign, rest) = match rest.as_bytes()[0] {
        b'-' => (1i64, &rest[1..]),
        b'+' => (-1i64, &rest[1..]),
        _ => (-1i64, rest),
    };
    let end = rest.find(|c: char| !(c.is_ascii_digit() || c == ':')).unwrap_or(rest.len());
    let num = &rest[..end];
    let (h, m) = num.split_once(':').unwrap_or((num, "0"));
    let h: i64 = h.parse().ok()?;
    let m: i64 = m.parse().ok()?;
    if h > 24 || m > 59 {
        return None;
    }
    Some(sign * (h * 3600 + m * 60))
}

// ---------------------------------------------------------------------------
// 掉电安全原子落盘
// ---------------------------------------------------------------------------

/// 掉电安全原子写：0600 临时文件 (O_CREAT|O_EXCL) -> sync_all -> .bak 备份 -> rename -> 父目录 sync_all
pub fn crash_safe_atomic_write(target: &Path, data: &[u8], pid_nonce: u64) -> std::io::Result<()> {
    crash_safe_atomic_write_with_mode(target, data, pid_nonce, 0o600, true)
}

pub fn crash_safe_atomic_write_with_mode(
    target: &Path,
    data: &[u8],
    pid_nonce: u64,
    mode: u32,
    write_bak: bool,
) -> std::io::Result<()> {
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    if !parent.exists() {
        fs::create_dir_all(&parent)?;
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700))?;
    }
    let file_name = target.file_name().and_then(|s| s.to_str()).unwrap_or("config.toml");
    let tmp_path = parent.join(format!(".{}.{}.{:016x}.tmp", file_name, std::process::id(), pid_nonce));
    let mut bak_name = target.as_os_str().to_owned();
    bak_name.push(".bak");
    let bak_path = PathBuf::from(bak_name);

    let existing_meta = match fs::symlink_metadata(target) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "拒绝向符号链接目标执行原子写入",
                ));
            }
            Some(m)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };

    let write_res = (|| -> std::io::Result<()> {
        let mut tmp_file = OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp_path)?;
        tmp_file.set_permissions(fs::Permissions::from_mode(mode))?;
        tmp_file.write_all(data)?;
        tmp_file.sync_all()?; // 1. 刷入文件内容与 inode
        Ok(())
    })();
    if let Err(e) = write_res {
        // ENOSPC / EROFS 等：立即中止并保留旧有效状态
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if write_bak {
        if let Some(m) = existing_meta {
            if m.is_file() && m.len() <= 16 * 1024 * 1024 {
                if let Ok(old) = fs::read(target) {
                    let bak_tmp = parent.join(format!(".{}.{:016x}.baktmp", file_name, pid_nonce));
                    let ok = (|| -> std::io::Result<()> {
                        let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&bak_tmp)?;
                        f.set_permissions(fs::Permissions::from_mode(0o600))?;
                        f.write_all(&old)?;
                        f.sync_all()?;
                        fs::rename(&bak_tmp, &bak_path)
                    })();
                    if ok.is_err() {
                        let _ = fs::remove_file(&bak_tmp);
                    }
                }
            }
        }
    }

    if let Err(e) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    // 3. 对父目录执行 fsync，确保 rename 后的目录项持久写入闪存
    if let Ok(dir_fd) = File::open(&parent) {
        let _ = dir_fd.sync_all();
    }
    Ok(())
}

pub fn random_nonce() -> u64 {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 8];
    let _ = ring::rand::SystemRandom::new().fill(&mut b);
    u64::from_le_bytes(b)
}

pub fn random_alnum(len: usize) -> String {
    use ring::rand::SecureRandom;
    const CHARS: &[u8] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let mut buf = vec![0u8; len];
    let _ = ring::rand::SystemRandom::new().fill(&mut buf);
    buf.iter().map(|b| CHARS[(*b as usize) % CHARS.len()] as char).collect()
}

/// 序列化并原子写入配置
pub fn save_config(path: &Path, cfg: &Config) -> Result<(), String> {
    let text = toml::to_string_pretty(cfg).map_err(|e| format!("序列化配置失败: {}", e))?;
    crash_safe_atomic_write(path, text.as_bytes(), random_nonce()).map_err(|e| format!("原子写入配置失败: {}", e))
}

pub fn parse_config(text: &str) -> Result<Config, String> {
    toml::from_str::<Config>(text).map_err(|e| format!("配置解析失败: {}", e))
}

/// 加载结果：配置 + 是否需要回写（初始化密码哈希、随机安全路径等）
pub struct LoadOutcome {
    pub config: Config,
    pub dirty: bool,
    pub created: bool,
}

/// 加载配置文件；不存在时生成默认配置。会补齐初始密码哈希与随机安全路径（拒绝符号链接与超大文件，保留合法纯 Passkey 配置）。
pub fn load_or_init(path: &Path) -> Result<LoadOutcome, String> {
    let (mut cfg, created) = match fs::symlink_metadata(path) {
        Ok(lmeta) => {
            if lmeta.file_type().is_symlink() {
                return Err(format!("拒绝读取符号链接配置文件: {}", path.display()));
            }
            if !lmeta.file_type().is_file() {
                return Err(format!("配置路径不是普通文件: {}", path.display()));
            }
            if lmeta.len() > MAX_CONFIG_FILE_BYTES {
                return Err(format!("配置文件超过 {} 字节大小上限", MAX_CONFIG_FILE_BYTES));
            }
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .map_err(|e| format!("读取配置失败: {}", e))?;
            let meta = file.metadata().map_err(|e| format!("读取配置失败: {}", e))?;
            if !meta.is_file() {
                return Err(format!("配置路径不是普通文件: {}", path.display()));
            }
            if meta.len() > MAX_CONFIG_FILE_BYTES {
                return Err(format!("配置文件超过 {} 字节大小上限", MAX_CONFIG_FILE_BYTES));
            }
            if meta.permissions().mode() & 0o077 != 0 {
                crate::log_warn!(
                    "config",
                    "配置文件权限过宽（{:o}），将收紧为 0600",
                    meta.permissions().mode() & 0o777
                );
                let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
            }
            let mut raw = Vec::new();
            file.take(MAX_CONFIG_FILE_BYTES + 1)
                .read_to_end(&mut raw)
                .map_err(|e| format!("读取配置失败: {}", e))?;
            if raw.len() as u64 > MAX_CONFIG_FILE_BYTES {
                return Err(format!("配置文件超过 {} 字节大小上限", MAX_CONFIG_FILE_BYTES));
            }
            let text = String::from_utf8(raw).map_err(|_| "配置文件不是合法 UTF-8 文本".to_string())?;
            (parse_config(&text)?, false)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Config::default(), true),
        Err(e) => return Err(format!("读取配置失败: {}", e)),
    };
    let mut dirty = created;
    if !cfg.admin.is_passkey_only()
        && crate::security::auth::PasswordHash::parse(&cfg.admin.password_hash).is_none()
    {
        cfg.admin.password_hash = crate::security::auth::PasswordHash::create(crate::security::auth::DEFAULT_INITIAL_PASSWORD)
            .map_err(|e| e.to_string())?
            .encode();
        cfg.admin.must_change_password = true;
        dirty = true;
    }
    if cfg.admin.secret_path == SECRET_PATH_PLACEHOLDER {
        cfg.admin.secret_path = format!("/_vane_{}", random_alnum(16));
        dirty = true;
    }
    if cfg.web_terminal.require_reauth && !cfg.module_reauth.web_terminal {
        cfg.module_reauth.web_terminal = true;
    }
    Ok(LoadOutcome { config: cfg, dirty, created })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vane-test-{}-{}", tag, random_alnum(8)));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn atomic_write_creates_0600_and_backup() {
        let d = tmpdir("aw");
        let target = d.join("config.toml");
        crash_safe_atomic_write(&target, b"first", 1).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"first");
        assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);
        crash_safe_atomic_write(&target, b"second", 2).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"second");
        let bak = d.join("config.toml.bak");
        assert_eq!(fs::read(&bak).unwrap(), b"first");
        assert_eq!(fs::metadata(&bak).unwrap().permissions().mode() & 0o777, 0o600);
        // 不残留临时文件
        let leftovers: Vec<_> = fs::read_dir(&d)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn atomic_write_fails_cleanly_when_tmp_exists() {
        let d = tmpdir("aw2");
        let target = d.join("c.toml");
        crash_safe_atomic_write(&target, b"ok", 7).unwrap();
        // 预先占用同名临时文件，O_EXCL 必须失败且目标保持原值
        let tmp = d.join(format!(".c.toml.{}.{:016x}.tmp", std::process::id(), 9u64));
        fs::write(&tmp, b"x").unwrap();
        assert!(crash_safe_atomic_write(&target, b"bad", 9).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"ok");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn default_config_is_valid_and_has_expected_defaults() {
        let c = Config::default();
        c.validate().unwrap();
        assert_eq!(c.admin.listen_lan, vec!["192.168.1.1:23456".to_string()]);
        assert_eq!(c.admin.secret_path, "/");
        assert_eq!(c.admin.username, "admin");
        assert!(c.admin.must_change_password);
        assert_eq!(c.admin.session_ttl_secs, 3600);
        assert!(!c.modules.web_terminal);
        assert!(!c.modules.stun);
        assert!(!c.modules.cron);
    }

    #[test]
    fn validation_rejects_bad_values() {
        let mut c = Config::default();
        c.admin.session_ttl_secs = 86_401;
        assert!(c.validate().is_err());
        c.admin.session_ttl_secs = 299;
        assert!(c.validate().is_err());
        c.admin.session_ttl_secs = 86_400;
        c.validate().unwrap();

        let mut c = Config::default();
        c.admin.listen_lan = vec!["0.0.0.0:23456".into()];
        assert!(c.validate().is_err());

        let mut c = Config::default();
        c.port_forwards.push(PortForwardConfig {
            name: "ssh".into(),
            listen_port: 22,
            target: "192.168.1.10:22".into(),
            ..Default::default()
        });
        assert!(c.validate().unwrap_err().contains("受保护端口"));
        c.port_forwards[0].listen_port = 2222;
        c.validate().unwrap();
        // 内核 DNAT 跨栈被拒绝
        c.port_forwards[0].engine = "kernel_dnat".into();
        assert!(c.validate().is_err());
        c.port_forwards[0].stack = "ipv4_only".into();
        c.validate().unwrap();
    }

    #[test]
    fn example_config_parses_and_validates() {
        let text = include_str!("../config.example.toml");
        let c = parse_config(text).unwrap();
        c.validate().unwrap();
        assert_eq!(c.ddns.len(), 2);
        assert!(matches!(c.ddns[1].source, DdnsSource::PrefixAndIid { .. }));
    }

    #[test]
    fn cidr_and_window_helpers() {
        let c = parse_cidr("192.168.1.0/24").unwrap();
        assert!(cidr_contains(&c, "192.168.1.77".parse().unwrap()));
        assert!(cidr_contains(&c, "::ffff:192.168.1.5".parse().unwrap()));
        assert!(!cidr_contains(&c, "192.168.2.1".parse().unwrap()));
        let c6 = parse_cidr("2001:db8::/32").unwrap();
        assert!(cidr_contains(&c6, "2001:db8:1::1".parse().unwrap()));
        let w = parse_time_window("23:00-06:30").unwrap();
        assert!(time_window_contains(w, 23 * 60 + 5));
        assert!(time_window_contains(w, 60));
        assert!(!time_window_contains(w, 12 * 60));
        assert_eq!(parse_tz_offset("+08:00"), Some(28_800));
        assert_eq!(parse_tz_offset("-0530"), Some(-19_800));
        assert_eq!(parse_posix_tz("CST-8"), Some(28_800));
    }

    #[test]
    fn load_or_init_bootstraps_default_password() {
        let d = tmpdir("load");
        let p = d.join("config.toml");
        let out = load_or_init(&p).unwrap();
        assert!(out.created && out.dirty);
        assert!(out.config.admin.must_change_password);
        assert_eq!(out.config.admin.secret_path, "/");
        let h = crate::security::auth::PasswordHash::parse(&out.config.admin.password_hash).unwrap();
        assert!(h.verify(b"admin321"));
        save_config(&p, &out.config).unwrap();
        let again = load_or_init(&p).unwrap();
        assert!(!again.dirty);
        assert_eq!(again.config.admin.secret_path, "/");

        // 显式写入占位符仍兼容自动生成 16 位随机安全路径
        let mut with_placeholder = again.config.clone();
        with_placeholder.admin.secret_path = SECRET_PATH_PLACEHOLDER.into();
        save_config(&p, &with_placeholder).unwrap();
        let upgraded = load_or_init(&p).unwrap();
        assert!(upgraded.dirty);
        assert_ne!(upgraded.config.admin.secret_path, SECRET_PATH_PLACEHOLDER);
        assert!(upgraded.config.admin.secret_path.starts_with("/_vane_"));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn vault_aware_validation_and_utf8_tz_safety() {
        assert_eq!(parse_tz_offset("+😀"), None);
        assert_eq!(parse_tz_offset("+中a"), None);
        assert_eq!(parse_posix_tz("FOO-9999999999999"), None);

        let vault = crate::security::vault::Vault::from_master(&[5u8; 32]);
        let mut c = Config::default();
        c.admin.totp_enabled = true;
        c.admin.totp_secret = vault.seal("admin.totp_secret", b"INVALID!").unwrap();
        assert!(c.validate_with_vault(Some(&vault)).is_err());

        c.admin.totp_enabled = false;
        c.admin.totp_secret.clear();
        c.reverse_proxy.push(ReverseProxyConfig {
            name: "rp1".into(),
            listen_port: 8443,
            rules: vec![ReverseProxyRule {
                host: "app.example.com".into(),
                upstream: "http://192.168.1.50:3000".into(),
                request_headers_set: [(
                    "Authorization".into(),
                    vault
                        .seal("reverse_proxy.rp1.rules.0.request_headers_set.Authorization", b"Bearer secret-tok")
                        .unwrap(),
                )]
                .into_iter()
                .collect(),
                ..Default::default()
            }],
            ..Default::default()
        });
        c.validate_with_vault(Some(&vault)).unwrap();

        c.reverse_proxy[0].rules[0].request_headers_set.insert(
            "X-Bad".into(),
            vault
                .seal("reverse_proxy.rp1.rules.0.request_headers_set.X-Bad", b"line1\r\nEvil: 1")
                .unwrap(),
        );
        assert!(c.validate_with_vault(Some(&vault)).is_err());

        c.reverse_proxy[0].rules[0].request_headers_set.remove("X-Bad");
        c.reverse_proxy[0].rules[0].upstream = "https://192.168.1.1:23456".into();
        assert!(c.validate_with_vault(Some(&vault)).is_err());
    }

    #[test]
    fn security_hardening_validations() {
        // VANE-H07 / VANE-M06: AdminConfig defaults & validation
        let mut c = Config::default();
        assert!(c.admin.allow_manual_update_upload);
        assert!(c.admin.update_signing_public_key.is_empty());
        assert!(!c.admin.allow_cron_exec);
        // 未写 allow_manual_update_upload 时反序列化默认为 true，显式写 false 时保持 false
        let parsed_default: Config = toml::from_str("[admin]\n").unwrap();
        assert!(parsed_default.admin.allow_manual_update_upload);
        let parsed_disabled: Config = toml::from_str("[admin]\nallow_manual_update_upload = false\n").unwrap();
        assert!(!parsed_disabled.admin.allow_manual_update_upload);
        c.admin.update_signing_public_key = "not-a-valid-key".into();
        assert!(c.validate().is_err());
        c.admin.update_signing_public_key = "00".repeat(32); // all-zero key rejected
        assert!(c.validate().is_err());
        c.admin.update_signing_public_key = "ab".repeat(32); // 32-byte hex
        c.validate().unwrap();
        c.admin.update_signing_public_key = format!("ed25519:{}", "ab".repeat(32));
        c.validate().unwrap();
        c.admin.update_signing_public_key = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            [7u8; 32],
        );
        c.validate().unwrap();

        // CronAction::Exec blocked when enabled and !allow_cron_exec
        let mut c = Config::default();
        c.cron.push(CronConfig {
            name: "cmd1".into(),
            enabled: true,
            action: CronAction::Exec {
                program: "/bin/echo".into(),
                args: vec!["hi".into()],
                cwd: String::new(),
            },
            ..Default::default()
        });
        assert!(c.validate().is_err());
        c.admin.allow_cron_exec = true;
        c.validate().unwrap();

        // VANE-M07 & VANE-I02: docker_socket, web_terminal.shell, upstream_sni
        let mut c = Config::default();
        c.admin.docker_socket = "relative/docker.sock".into();
        assert!(c.validate().is_err());
        c.admin.docker_socket = "/var/run/../docker.sock".into();
        assert!(c.validate().is_err());
        c.admin.docker_socket = "/var/run/docker.sock".into();
        c.web_terminal.shell = "/bin/./sh".into();
        assert!(c.validate().is_err());
        c.web_terminal.shell = "/bin//sh".into();
        assert!(c.validate().is_err());
        c.web_terminal.shell = "/bin/sh".into();
        c.validate().unwrap();

        // VANE-M12: validate_safe_abs_dir prefix checks & ACME 2-label requirement
        for bad_dir in ["/", "/etc", "/etc/", "/etc/ssl", "/etc/.", "//etc", "/root/.ssh", "/var/run/vane", "/usr/local/certs"] {
            assert!(validate_safe_abs_dir("test", bad_dir).is_err(), "expected reject for {}", bad_dir);
        }
        for ok_dir in ["/data/vane/certs", "/var/lib/vane/certs", "/tmp/vane-certs", "/etc_custom/certs"] {
            assert!(validate_safe_abs_dir("test", ok_dir).is_ok(), "expected accept for {}", ok_dir);
        }
        assert!(validate_acme_domain("ssl").is_err());
        assert!(validate_acme_domain("localhost").is_err());
        assert!(validate_acme_domain("*.localhost").is_err());
        assert!(validate_acme_domain("example.com").is_ok());
        assert!(validate_acme_domain("*.example.com").is_ok());

        // VANE-H01: reverse_proxy upstream trailing dot, non-canonical numeric IPv4, upstream_sni, live admin listeners
        let mut c = Config::default();
        c.reverse_proxy.push(ReverseProxyConfig {
            name: "rp".into(),
            listen_port: 8443,
            rules: vec![ReverseProxyRule {
                host: "app.example.com".into(),
                upstream: "http://192.168.1.50:3000".into(),
                upstream_sni: "bad sni!".into(),
                ..Default::default()
            }],
            ..Default::default()
        });
        assert!(c.validate().is_err());
        c.reverse_proxy[0].rules[0].upstream_sni = "*.example.com".into();
        assert!(c.validate().is_err());
        c.reverse_proxy[0].rules[0].upstream_sni = "backend.example.com".into();
        c.validate().unwrap();

        for bad_up in [
            "http://localhost.:23456",
            "http://localhost.:22",
            "http://127.1:80",
            "http://2130706433:80",
            "http://0177.0.0.1:80",
            "http://0x7f000001:80",
            "http://127.0.0.1.:80",
        ] {
            c.reverse_proxy[0].rules[0].upstream = bad_up.into();
            assert!(c.validate().is_err(), "expected upstream reject for {}", bad_up);
        }

        // Live admin listener differs from pending config: must still block exposure!
        c.reverse_proxy[0].rules[0].upstream = "https://192.168.1.1:24444".into();
        c.validate().unwrap();
        let live: SocketAddr = "192.168.1.1:24444".parse().unwrap();
        assert!(c.validate_with_vault_and_listeners(None, &[live]).is_err());

        // VANE-H01: port_forwards open_wan_firewall=false without LAN bind_interface treated as WAN-exposed
        let mut c = Config::default();
        c.port_forwards.push(PortForwardConfig {
            name: "pf_loop".into(),
            listen_port: 12222,
            engine: "userspace_splice".into(),
            open_wan_firewall: false,
            bind_interface: String::new(),
            target: "127.0.0.1:22".into(),
            ..Default::default()
        });
        assert!(c.validate().is_err());
    }

    #[test]
    fn load_or_init_preserves_passkey_only_and_rejects_symlink() {
        let d = tmpdir("pkonly");
        let p = d.join("config.toml");
        let mut cfg = Config::default();
        cfg.admin.secret_path = "/_vane_custompath1".into();
        cfg.admin.password_login_enabled = false;
        cfg.admin.must_change_password = false;
        cfg.admin.password_hash.clear();
        cfg.admin.passkey_enabled = true;
        cfg.admin.passkeys.push(PasskeyEntry {
            id: "cred1".into(),
            name: "Key".into(),
            rp_id: "example.com".into(),
            alg: -8,
            pubkey_b64: base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, [9u8; 32]),
            sign_count: 0,
            created_at: 1,
            last_used_at: 0,
        });
        save_config(&p, &cfg).unwrap();
        let loaded = load_or_init(&p).unwrap();
        assert!(!loaded.dirty);
        assert!(loaded.config.admin.password_hash.is_empty());
        assert!(!loaded.config.admin.must_change_password);

        // Symlink config.toml must be rejected
        let sym = d.join("symlink.toml");
        std::os::unix::fs::symlink(&p, &sym).unwrap();
        assert!(load_or_init(&sym).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn reverse_proxy_web_ports_modes_and_bind_validations() {
        // 1) effective_redirect_https_port 修复 listen_port=80 误跳 :80 问题
        let rp80 = ReverseProxyConfig {
            listen_port: 80,
            ..Default::default()
        };
        assert_eq!(rp80.effective_redirect_https_port(), 443);
        let rp443 = ReverseProxyConfig {
            listen_port: 443,
            http_redirect_port: 80,
            ..Default::default()
        };
        assert_eq!(rp443.effective_redirect_https_port(), 443);
        let rp8443 = ReverseProxyConfig {
            listen_port: 8443,
            http_redirect_port: 80,
            ..Default::default()
        };
        assert_eq!(rp8443.effective_redirect_https_port(), 8443);
        let rp_custom = ReverseProxyConfig {
            listen_mode: "http_redirect".into(),
            listen_port: 80,
            redirect_https_port: 9443,
            ..Default::default()
        };
        assert_eq!(rp_custom.effective_redirect_https_port(), 9443);

        // 2) allow_wan_web_ports 控制 WAN 80/443，且仅限非纯内网绑定
        let mut c = Config::default();
        c.reverse_proxy.push(ReverseProxyConfig {
            name: "web_main".into(),
            listen_port: 443,
            http_redirect_port: 80,
            open_wan_firewall: true,
            ..Default::default()
        });
        assert!(c.validate().is_err(), "default allow_wan_web_ports=false must reject 80/443 WAN");
        c.firewall.allow_wan_web_ports = true;
        c.validate().unwrap();

        // 仅绑定 LAN/Tailscale 内网地址时禁止 open_wan_firewall=true 开放 WAN 80/443
        c.reverse_proxy[0].bind_addresses = vec!["192.168.31.1".into(), "100.83.68.168".into()];
        assert!(c.validate().is_err());
        // 包含 IPv6 通配 :: 时允许（仅对 IPv6 放行）
        c.reverse_proxy[0].bind_addresses.push("::".into());
        c.validate().unwrap();
        // 关闭 open_wan_firewall 时纯内网绑定完全允许
        c.reverse_proxy[0].bind_addresses = vec!["192.168.31.1".into()];
        c.reverse_proxy[0].open_wan_firewall = false;
        c.validate().unwrap();

        // 3) http_plain 安全底线：禁止 open_wan_firewall、禁止 http_redirect_port、禁止 auth_gate
        let mut plain_cfg = Config::default();
        plain_cfg.firewall.allow_wan_web_ports = true;
        plain_cfg.reverse_proxy.push(ReverseProxyConfig {
            name: "lan_http".into(),
            listen_mode: "http_plain".into(),
            listen_port: 80,
            open_wan_firewall: true,
            ..Default::default()
        });
        assert!(plain_cfg.validate().is_err());
        plain_cfg.reverse_proxy[0].open_wan_firewall = false;
        plain_cfg.reverse_proxy[0].rules.push(ReverseProxyRule {
            host: "lan.example.com".into(),
            upstream: "http://192.168.31.50:8080".into(),
            auth_gate: true,
            ..Default::default()
        });
        assert!(plain_cfg.validate().is_err(), "http_plain must reject auth_gate");
        plain_cfg.reverse_proxy[0].rules[0].auth_gate = false;
        plain_cfg.validate().unwrap();

        // 4) 伴生 http_redirect_port 端口冲突校验
        let mut col = Config::default();
        col.reverse_proxy.push(ReverseProxyConfig {
            name: "https_a".into(),
            listen_port: 443,
            http_redirect_port: 80,
            open_wan_firewall: false,
            ..Default::default()
        });
        col.reverse_proxy.push(ReverseProxyConfig {
            name: "http_b".into(),
            listen_mode: "http_redirect".into(),
            listen_port: 80,
            open_wan_firewall: false,
            ..Default::default()
        });
        assert!(col.validate().is_err());
    }
}
