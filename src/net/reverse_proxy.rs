//! 基于 Hyper 的双栈 HTTP/1.1、HTTP/2 流式反代，连接和升级任务随监听器回收。
use crate::{
    config::{cidr_contains, parse_cidr, ReverseProxyConfig, ReverseProxyRule},
    firewall::{FirewallManager, FirewallRule},
    net::{
        dual_stack::{bind_flexible_tcp, BanKey, StackMode},
        listener::{ConnectionQuota, PeerQuota},
        tls_resolver::{CertTable, DynamicCertResolver},
    },
    security::{
        fail2ban::Fail2Ban,
        proxy_gate::{
            parse_query_pairs, percent_encode_query, render_gate_login_html, render_gate_logout_html,
            sanitize_next_path, GATE_LOGIN_PATH, GATE_LOGOUT_PATH, PROXY_GATE_COOKIE_NAME,
        },
    },
};
use super::{
    proxy_body::{Driver, StreamBody},
    proxy_io::{ActiveRequestGuard, HttpActivity, TimedIo},
    update_rule_status, RuleRuntimeStatus, RuleStatusMap,
};
use arc_swap::ArcSwap;
use axum::body::Body;
use http::{HeaderMap,HeaderValue,Method,Request,Response,StatusCode,Uri,Version,header};
use http_body_util::{BodyExt, Limited};
use hyper::{body::Incoming,service::service_fn};
use hyper_util::rt::{TokioIo,TokioTimer};
use std::{collections::BTreeMap,convert::Infallible,future::Future,net::{IpAddr,SocketAddr},pin::Pin,sync::{Arc,atomic::{AtomicBool,Ordering}},time::Duration};
use tokio::{net::{TcpListener,TcpStream},sync::watch};
use tokio_rustls::TlsAcceptor;
use tokio_util::{sync::CancellationToken,task::TaskTracker};

pub const HOP_BY_HOP_HEADERS:&[&str]=&["connection","keep-alive","proxy-authenticate","proxy-authorization","te","trailer","trailers","transfer-encoding","upgrade"];

pub fn companion_redirect_fw_rule_name(listener_name: &str) -> String {
    format!("{listener_name}__http_redirect")
}

pub(crate) fn format_https_redirect_location(host: &str, path: &str, target_port: u16) -> String {
    let authority_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if target_port == 443 {
        format!("https://{authority_host}{path}")
    } else {
        format!("https://{authority_host}:{target_port}{path}")
    }
}

fn rule_uses_case_insensitive_prefix(rule: &ReverseProxyRule) -> bool {
    rule.auth_gate || !rule.allowed_cidrs.is_empty() || !rule.denied_cidrs.is_empty()
}

pub fn path_matches_prefix_ci(path: &str, prefix: &str, case_insensitive: bool) -> bool {
    if prefix.is_empty() || prefix == "/" {
        return true;
    }
    let clean_prefix = prefix.trim_end_matches('/');
    if clean_prefix.is_empty() {
        return true;
    }
    if case_insensitive {
        path.get(..clean_prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(clean_prefix))
            && (path.len() == clean_prefix.len() || path.as_bytes()[clean_prefix.len()] == b'/')
    } else {
        path.strip_prefix(clean_prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }
}

pub fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    path_matches_prefix_ci(path, prefix, false)
}

pub fn normalize_unreserved_percent(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out = String::with_capacity(path.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                let b = ((h << 4) | l) as u8;
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                    out.push(b as char);
                    i += 3;
                    continue;
                }
            }
        }
        let ch = path[i..].chars().next().unwrap_or('/');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub fn is_canonical_request_path(path: &str) -> bool {
    if !path.starts_with('/')
        || path.contains("//")
        || path.contains('\\')
        || path.contains('\0')
        || path.contains(';')
    {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%2e")
        || lower.contains("%00")
        || lower.contains("%3b")
    {
        return false;
    }
    let decoded = normalize_unreserved_percent(path);
    !decoded.split('/').any(|seg| seg == "." || seg == "..")
}

fn clean_host_only(host: &str) -> String {
    host.parse::<http::uri::Authority>()
        .map(|value| value.host().trim_matches(['[', ']']).to_ascii_lowercase())
        .unwrap_or_else(|_| host.to_ascii_lowercase())
}

fn host_matches_rule(r: &ReverseProxyRule, clean_host: &str) -> bool {
    r.enabled
        && (r.host.eq_ignore_ascii_case(clean_host)
            || r.host.strip_prefix("*.").is_some_and(|suffix| {
                clean_host
                    .split_once('.')
                    .is_some_and(|(head, tail)| !head.is_empty() && tail.eq_ignore_ascii_case(suffix))
            }))
}

fn has_gated_rule_for_host(rules: &[ReverseProxyRule], host: &str) -> bool {
    let clean_host = clean_host_only(host);
    rules.iter().any(|r| r.auth_gate && host_matches_rule(r, &clean_host))
}

pub fn match_rule<'a>(rules: &'a [ReverseProxyRule], host: &str, path: &str) -> Option<&'a ReverseProxyRule> {
    let clean_host = clean_host_only(host);
    let norm_path = normalize_unreserved_percent(path);
    rules
        .iter()
        .filter(|r| {
            host_matches_rule(r, &clean_host)
                && path_matches_prefix_ci(&norm_path, &r.path_prefix, rule_uses_case_insensitive_prefix(r))
        })
        .max_by_key(|r| {
            let clean_len = r.path_prefix.trim_end_matches('/').len();
            (clean_len, !r.host.starts_with("*."))
        })
}

pub fn check_rule_cidr_access(rule: &ReverseProxyRule, client_ip: IpAddr) -> bool {
    for d in &rule.denied_cidrs {
        if let Ok(cidr) = parse_cidr(d) {
            if cidr_contains(&cidr, client_ip) {
                return false;
            }
        }
    }
    if rule.allowed_cidrs.is_empty() {
        return true;
    }
    for a in &rule.allowed_cidrs {
        if let Ok(cidr) = parse_cidr(a) {
            if cidr_contains(&cidr, client_ip) {
                return true;
            }
        }
    }
    false
}

pub fn rewrite_request_path(path: &str, rule: &ReverseProxyRule) -> String {
    let (raw_path, query) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };
    let norm_path = normalize_unreserved_percent(raw_path);
    let clean_prefix = rule.path_prefix.trim_end_matches('/');
    let rewritten_path = if !rule.strip_prefix || clean_prefix.is_empty() {
        norm_path
    } else if path_matches_prefix_ci(&norm_path, clean_prefix, rule_uses_case_insensitive_prefix(rule)) {
        let stripped = &norm_path[clean_prefix.len()..];
        if stripped.is_empty() {
            "/".to_string()
        } else if stripped.starts_with('/') {
            stripped.to_string()
        } else {
            format!("/{stripped}")
        }
    } else {
        norm_path
    };
    match query {
        Some(q) => format!("{rewritten_path}?{q}"),
        None => rewritten_path,
    }
}

pub fn render_redirect_location(
    template: &str,
    path: &str,
    stun_addrs: &BTreeMap<String, String>,
) -> String {
    render_redirect_location_safe(template, path, stun_addrs).unwrap_or_else(|| {
        if template.starts_with("//") || template.starts_with("/\\") {
            "/".to_string()
        } else {
            template.to_string()
        }
    })
}

pub fn render_redirect_location_safe(
    template: &str,
    path: &str,
    stun_addrs: &BTreeMap<String, String>,
) -> Option<String> {
    if template.starts_with("//") || template.starts_with("/\\") {
        return None;
    }
    // 先在服务端模板上展开 STUN 变量并检查是否未就绪，再插入请求 {{path}}，杜绝请求路径模板注入泄露 STUN 端点
    let mut out = template.to_string();
    for (name, addr) in stun_addrs {
        let token = format!("{{{{stun.{}.public_addr}}}}", name);
        out = out.replace(&token, addr);
    }
    if out.contains("{{stun.") {
        return None;
    }
    let mut rendered = out.replace("{{path}}", path);
    if rendered.contains('\r') || rendered.contains('\n') || rendered.contains('\0') {
        return None;
    }
    let is_absolute = rendered.starts_with("http://") || rendered.starts_with("https://");
    if !is_absolute {
        if rendered.starts_with("//") {
            let collapsed = rendered.trim_start_matches('/');
            rendered = format!("/{collapsed}");
        }
        if rendered.starts_with("//") || rendered.starts_with("/\\") {
            return None;
        }
    }
    Some(rendered)
}

pub type GateLoginFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(String, u64), (StatusCode, String)>> + Send + 'a>>;

/// 授权策略由管理面实现；数据面不会接触密码或哈希。
pub trait ProxyAuthorization: Send + Sync {
    fn session(&self, headers: &HeaderMap, peer: IpAddr) -> Option<[u8; 32]>;
    fn websocket_ticket(&self, ticket: &str, target: &str, peer: IpAddr) -> Option<[u8; 32]>;
    fn session_alive(&self, session: &[u8; 32]) -> bool;
    fn gate_portal_enabled(&self) -> bool {
        false
    }
    fn gate_session(
        &self,
        _headers: &HeaderMap,
        _host: &str,
        _allowed_users: &[String],
        _peer: IpAddr,
    ) -> Option<[u8; 32]> {
        None
    }
    fn gate_login<'a>(
        &'a self,
        _host: String,
        _allowed_users: Vec<String>,
        _username: String,
        _password: String,
        _peer: IpAddr,
    ) -> GateLoginFuture<'a> {
        Box::pin(async { Err((StatusCode::UNAUTHORIZED, "门禁认证未启用".to_string())) })
    }
    fn gate_logout(&self, _headers: &HeaderMap) {}
    fn trusted_origin(&self, origin: &str, authority: &str) -> bool {
        crate::web::boundary::origin_authority(origin)
            == crate::web::boundary::origin_authority(&format!("https://{authority}"))
            && crate::web::boundary::origin_authority(origin).is_some()
    }
}
struct NoAuthorization;
impl ProxyAuthorization for NoAuthorization {
    fn session(&self,_:&HeaderMap,_:IpAddr)->Option<[u8;32]>{None}
    fn websocket_ticket(&self,_:&str,_:&str,_:IpAddr)->Option<[u8;32]>{None}
    fn session_alive(&self,_:&[u8;32])->bool{false}
}

#[derive(Clone)]
struct TrackedExecutor {tasks:TaskTracker,cancel:CancellationToken}
impl<F> hyper::rt::Executor<F> for TrackedExecutor where F:Future+Send+'static,F::Output:Send {
    fn execute(&self,future:F){let cancel=self.cancel.clone();self.tasks.spawn(async move{tokio::select!{_=cancel.cancelled()=>{},_=future=>{}}});}
}
struct CancelOnDrop(CancellationToken);
impl Drop for CancelOnDrop{fn drop(&mut self){self.0.cancel();}}
#[derive(Clone, Copy, Debug)]
pub struct ProxyTimeouts {
    pub tls_handshake: Duration,
    pub http_header: Duration,
}

impl Default for ProxyTimeouts {
    fn default() -> Self {
        Self {
            tls_handshake: Duration::from_secs(5),
            http_header: Duration::from_secs(10),
        }
    }
}

#[derive(Clone, Default)]
pub struct ReverseProxyRuntimeOptions {
    pub timeouts: ProxyTimeouts,
    pub status_map: Option<RuleStatusMap>,
    pub admin_listeners: Vec<SocketAddr>,
    pub fail2ban: Option<Arc<Fail2Ban>>,
    pub reuse_port: bool,
    pub h2_idle_timeout: Option<Duration>,
    pub max_conns_per_peer: Option<usize>,
}

impl ReverseProxyRuntimeOptions {
    pub fn with_timeouts(mut self, timeouts: ProxyTimeouts) -> Self {
        self.timeouts = timeouts;
        self
    }
    pub fn with_status_map(mut self, status_map: Option<RuleStatusMap>) -> Self {
        self.status_map = status_map;
        self
    }
    pub fn with_admin_listeners(mut self, admin_listeners: Vec<SocketAddr>) -> Self {
        self.admin_listeners = admin_listeners;
        self
    }
    pub fn with_fail2ban(mut self, fail2ban: Option<Arc<Fail2Ban>>) -> Self {
        self.fail2ban = fail2ban;
        self
    }
    pub fn with_reuse_port(mut self, reuse_port: bool) -> Self {
        self.reuse_port = reuse_port;
        self
    }
    pub fn with_h2_idle_timeout(mut self, timeout: Duration) -> Self {
        self.h2_idle_timeout = Some(timeout);
        self
    }
    pub fn with_max_conns_per_peer(mut self, max_per_peer: usize) -> Self {
        self.max_conns_per_peer = Some(max_per_peer.max(1));
        self
    }
}

struct Context {
    rules: Arc<Vec<ReverseProxyRule>>,
    stun: Arc<ArcSwap<BTreeMap<String, String>>>,
    peer: SocketAddr,
    sni: Option<String>,
    is_https: bool,
    auth: Arc<dyn ProxyAuthorization>,
    executor: TrackedExecutor,
    admin_listeners: Arc<Vec<SocketAddr>>,
}

pub async fn run_reverse_proxy_listener(cfg:ReverseProxyConfig,table:Arc<ArcSwap<CertTable>>,global:ConnectionQuota,firewall:Arc<FirewallManager>,stun:Arc<ArcSwap<BTreeMap<String,String>>>,shutdown:watch::Receiver<bool>)->Result<(),String>{
    run_reverse_proxy_authorized(cfg,table,global,firewall,stun,shutdown,Arc::new(NoAuthorization)).await
}
pub async fn run_reverse_proxy_authorized(cfg:ReverseProxyConfig,table:Arc<ArcSwap<CertTable>>,global:ConnectionQuota,firewall:Arc<FirewallManager>,stun:Arc<ArcSwap<BTreeMap<String,String>>>,shutdown:watch::Receiver<bool>,auth:Arc<dyn ProxyAuthorization>)->Result<(),String>{
    run_reverse_proxy_with_options(cfg,table,global,firewall,stun,shutdown,auth,ProxyTimeouts::default()).await
}
#[allow(clippy::too_many_arguments)]
pub async fn run_reverse_proxy_with_options(cfg:ReverseProxyConfig,table:Arc<ArcSwap<CertTable>>,global:ConnectionQuota,firewall:Arc<FirewallManager>,stun:Arc<ArcSwap<BTreeMap<String,String>>>,shutdown:watch::Receiver<bool>,auth:Arc<dyn ProxyAuthorization>,timeouts:ProxyTimeouts)->Result<(),String>{
    run_reverse_proxy_with_status(cfg,table,global,firewall,stun,shutdown,auth,timeouts,None).await
}
#[allow(clippy::too_many_arguments)]
pub async fn run_reverse_proxy_with_status(cfg:ReverseProxyConfig,table:Arc<ArcSwap<CertTable>>,global:ConnectionQuota,firewall:Arc<FirewallManager>,stun:Arc<ArcSwap<BTreeMap<String,String>>>,shutdown:watch::Receiver<bool>,auth:Arc<dyn ProxyAuthorization>,timeouts:ProxyTimeouts,status_map:Option<RuleStatusMap>)->Result<(),String>{
    run_reverse_proxy_with_runtime_options(
        cfg,
        table,
        global,
        firewall,
        stun,
        shutdown,
        auth,
        ReverseProxyRuntimeOptions {
            timeouts,
            status_map,
            ..Default::default()
        },
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_reverse_proxy_with_runtime_options(
    cfg: ReverseProxyConfig,
    table: Arc<ArcSwap<CertTable>>,
    global: ConnectionQuota,
    firewall: Arc<FirewallManager>,
    stun: Arc<ArcSwap<BTreeMap<String, String>>>,
    mut shutdown: watch::Receiver<bool>,
    auth: Arc<dyn ProxyAuthorization>,
    options: ReverseProxyRuntimeOptions,
) -> Result<(), String> {
    let status_map = options.status_map;
    let timeouts = options.timeouts;
    let admin_listeners = Arc::new(options.admin_listeners);
    let fail2ban = options.fail2ban;
    let h2_idle_override = options.h2_idle_timeout;
    let companion_fw_name = companion_redirect_fw_rule_name(&cfg.name);
    let mut rt = RuleRuntimeStatus {
        name: cfg.name.clone(),
        enabled: cfg.enabled,
        listen_port: cfg.listen_port,
        stack: cfg.stack.clone(),
        proto: "tcp".into(),
        http_redirect_port: if cfg.listen_mode == "tls_auto" { cfg.http_redirect_port } else { 0 },
        http_redirect_active: false,
        ..Default::default()
    };
    if !cfg.enabled {
        rt.status = "disabled".into();
        update_rule_status(&status_map, rt);
        let r1 = firewall.remove_rule("reverse_proxy", &cfg.name).await;
        let r2 = firewall.remove_rule("reverse_proxy", &companion_fw_name).await;
        return r1.and(r2);
    }
    if cfg.rules.iter().any(|rule| rule.enabled && rule.upstream_tls_mode == "insecure_skip_verify") {
        crate::logger::log(crate::logger::Level::Warn, "reverse_proxy", "此监听器包含显式跳过上游证书校验的规则");
    }
    let bind_addrs: Vec<IpAddr> = cfg
        .bind_addresses
        .iter()
        .filter_map(|s| s.trim().trim_matches(['[', ']']).parse::<IpAddr>().ok())
        .collect();
    let stack_mode = StackMode::parse(&cfg.stack);
    let bound = match bind_flexible_tcp(cfg.listen_port, stack_mode, &cfg.bind_interface, &bind_addrs, options.reuse_port) {
        Ok(b) => b,
        Err(e) => {
            let msg = format!("反代监听端口 {} 绑定失败: {}", cfg.listen_port, e);
            rt.status = "failed".into();
            rt.last_error = msg.clone();
            update_rule_status(&status_map, rt);
            return Err(msg);
        }
    };
    if cfg.open_wan_firewall && cfg.listen_mode != "http_plain" && (bound.wan_exposable_v4 || bound.wan_exposable_v6) {
        if let Err(error) = firewall
            .upsert_rule(FirewallRule::WanInput {
                owner_module: "reverse_proxy".into(),
                rule_name: cfg.name.clone(),
                proto: "tcp".into(),
                port: cfg.listen_port,
                ipv4: bound.wan_exposable_v4,
                ipv6: bound.wan_exposable_v6,
            })
            .await
        {
            let _ = firewall.remove_rule("reverse_proxy", &cfg.name).await;
            let _ = firewall.remove_rule("reverse_proxy", &companion_fw_name).await;
            rt.status = "failed".into();
            rt.last_error = error.clone();
            update_rule_status(&status_map, rt);
            return Err(error);
        }
    } else {
        let _ = firewall.remove_rule("reverse_proxy", &cfg.name).await;
    }

    let bound_v4 = bound.has_v4();
    let bound_v6 = bound.has_v6();
    let quota = ConnectionQuota::new(cfg.max_concurrent_conns);
    let peer_quota = match options.max_conns_per_peer {
        Some(limit) => PeerQuota::new(limit),
        None => PeerQuota::for_rule_capacity(cfg.max_concurrent_conns),
    };
    let rules = Arc::new(cfg.rules.clone());
    let cancel = CancellationToken::new();
    let _cancel = CancelOnDrop(cancel.clone());
    let redirect_target_port = cfg.effective_redirect_https_port();
    let mut listeners = tokio::task::JoinSet::new();
    let mut companion_listeners = tokio::task::JoinSet::new();
    let mut companion_warning = String::new();

    match cfg.listen_mode.as_str() {
        "http_redirect" => {
            let _ = firewall.remove_rule("reverse_proxy", &companion_fw_name).await;
            for listener in bound.listeners {
                listeners.spawn(accept_http_redirect_loop(
                    listener,
                    cfg.listen_port,
                    redirect_target_port,
                    rules.clone(),
                    global.clone(),
                    quota.clone(),
                    peer_quota.clone(),
                    fail2ban.clone(),
                    cancel.clone(),
                    timeouts,
                ));
            }
        }
        "http_plain" => {
            let _ = firewall.remove_rule("reverse_proxy", &companion_fw_name).await;
            for listener in bound.listeners {
                listeners.spawn(accept_http_plain_loop(
                    listener,
                    cfg.listen_port,
                    rules.clone(),
                    global.clone(),
                    quota.clone(),
                    peer_quota.clone(),
                    fail2ban.clone(),
                    admin_listeners.clone(),
                    stun.clone(),
                    auth.clone(),
                    cancel.clone(),
                    timeouts,
                    h2_idle_override,
                ));
            }
        }
        _ => {
            let mut tls = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(DynamicCertResolver::new(table, cfg.strict_sni)));
            tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            let acceptor = TlsAcceptor::from(Arc::new(tls));
            for listener in bound.listeners {
                listeners.spawn(accept_loop(
                    listener,
                    cfg.listen_port,
                    redirect_target_port,
                    acceptor.clone(),
                    rules.clone(),
                    global.clone(),
                    quota.clone(),
                    peer_quota.clone(),
                    fail2ban.clone(),
                    admin_listeners.clone(),
                    stun.clone(),
                    auth.clone(),
                    cancel.clone(),
                    timeouts,
                    h2_idle_override,
                ));
            }
            // 可选伴生 HTTP 跳转端口（如 443 主监听器伴生 80 -> 443 跳转）：故障严格隔离，绝不拖垮主 HTTPS 服务
            if cfg.http_redirect_port != 0 {
                match bind_flexible_tcp(cfg.http_redirect_port, stack_mode, &cfg.bind_interface, &bind_addrs, false) {
                    Ok(cbound) => {
                        let fw_ok = if cfg.open_wan_firewall && (cbound.wan_exposable_v4 || cbound.wan_exposable_v6) {
                            match firewall
                                .upsert_rule(FirewallRule::WanInput {
                                    owner_module: "reverse_proxy".into(),
                                    rule_name: companion_fw_name.clone(),
                                    proto: "tcp".into(),
                                    port: cfg.http_redirect_port,
                                    ipv4: cbound.wan_exposable_v4,
                                    ipv6: cbound.wan_exposable_v6,
                                })
                                .await
                            {
                                Ok(()) => true,
                                Err(err) => {
                                    let _ = firewall.remove_rule("reverse_proxy", &companion_fw_name).await;
                                    companion_warning = format!(
                                        "伴生 HTTP :{} 防火墙放行失败（主 HTTPS :{} 正常运行）: {}",
                                        cfg.http_redirect_port, cfg.listen_port, err
                                    );
                                    crate::logger::log(crate::logger::Level::Warn, "reverse_proxy", &companion_warning);
                                    false
                                }
                            }
                        } else {
                            let _ = firewall.remove_rule("reverse_proxy", &companion_fw_name).await;
                            true
                        };
                        if fw_ok {
                            rt.http_redirect_active = true;
                            for cl in cbound.listeners {
                                companion_listeners.spawn(accept_http_redirect_loop(
                                    cl,
                                    cfg.http_redirect_port,
                                    redirect_target_port,
                                    rules.clone(),
                                    global.clone(),
                                    quota.clone(),
                                    peer_quota.clone(),
                                    fail2ban.clone(),
                                    cancel.clone(),
                                    timeouts,
                                ));
                            }
                        }
                    }
                    Err(e) => {
                        let _ = firewall.remove_rule("reverse_proxy", &companion_fw_name).await;
                        companion_warning = format!(
                            "伴生 HTTP :{} 绑定失败（可能被路由器系统 nginx 占用，主 HTTPS :{} 保持正常运行）: {}",
                            cfg.http_redirect_port, cfg.listen_port, e
                        );
                        crate::logger::log(crate::logger::Level::Warn, "reverse_proxy", &companion_warning);
                    }
                }
            } else {
                let _ = firewall.remove_rule("reverse_proxy", &companion_fw_name).await;
            }
        }
    }

    rt.bound_v4 = bound_v4;
    rt.bound_v6 = bound_v6;
    rt.status = "running".into();
    rt.last_error = companion_warning;
    rt.quota = Some(quota.clone());
    update_rule_status(&status_map, rt.clone());

    let result = if *shutdown.borrow() {
        Ok(())
    } else {
        tokio::select! {
            _ = shutdown.changed() => Ok(()),
            result = listeners.join_next() => match result {
                Some(Ok(result)) => result,
                _ => Err("反代监听任务异常结束".into()),
            },
        }
    };
    cancel.cancel();
    while listeners.join_next().await.is_some() {}
    while companion_listeners.join_next().await.is_some() {}
    let cleanup1 = firewall.remove_rule("reverse_proxy", &cfg.name).await;
    let cleanup2 = firewall.remove_rule("reverse_proxy", &companion_fw_name).await;
    let final_res = result.and(cleanup1).and(cleanup2);
    rt.bound_v4 = false;
    rt.bound_v6 = false;
    rt.http_redirect_active = false;
    rt.quota = None;
    match &final_res {
        Ok(()) => {
            rt.status = "disabled".into();
            rt.last_error.clear();
        }
        Err(e) => {
            rt.status = "failed".into();
            rt.last_error = e.clone();
        }
    }
    update_rule_status(&status_map, rt);
    final_res
}

#[allow(clippy::too_many_arguments)]
async fn accept_loop(
    listener: TcpListener,
    port: u16,
    redirect_target_port: u16,
    acceptor: TlsAcceptor,
    rules: Arc<Vec<ReverseProxyRule>>,
    global: ConnectionQuota,
    quota: ConnectionQuota,
    peer_quota: PeerQuota,
    fail2ban: Option<Arc<Fail2Ban>>,
    admin_listeners: Arc<Vec<SocketAddr>>,
    stun: Arc<ArcSwap<BTreeMap<String, String>>>,
    auth: Arc<dyn ProxyAuthorization>,
    cancel: CancellationToken,
    timeouts: ProxyTimeouts,
    h2_idle_override: Option<Duration>,
) -> Result<(), String> {
    let mut connections=tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _=cancel.cancelled()=>break,
            _=connections.join_next(),if !connections.is_empty()=>{},
            accepted=listener.accept()=>{
                let (mut stream,peer)=match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        crate::logger::log(crate::logger::Level::Warn, "reverse_proxy", &format!("反代端口 {} accept 错误: {}", port, e));
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let peer_key = BanKey::from_peer(peer.ip());
                if fail2ban.as_ref().is_some_and(|f| f.is_key_banned(peer_key)) {
                    continue;
                }
                let Some(peer_permit) = peer_quota.try_acquire(peer_key) else { continue };
                let Some(global_permit)=global.try_acquire()else{continue};
                let Some(local_permit)=quota.try_acquire()else{continue};
                let acceptor=acceptor.clone();let rules=rules.clone();let stun=stun.clone();let auth=auth.clone();
                let admin_listeners=admin_listeners.clone();
                let cancel=cancel.child_token();
                connections.spawn(async move{
                    let (_global,_local,_peer)=(global_permit,local_permit,peer_permit);let _cancel=CancelOnDrop(cancel.clone());
                    let tasks=TaskTracker::new();
                    let work=async {
                        if !sniff(&mut stream,redirect_target_port,&rules,timeouts.http_header).await?{return Ok(());}
                        let tls=tokio::time::timeout(timeouts.tls_handshake,acceptor.accept(stream)).await.map_err(|_|"反代 TLS 握手超时".to_string())?.map_err(|e|format!("反代 TLS 握手失败: {e}"))?;
                        let sni=tls.get_ref().1.server_name().map(str::to_owned);
                        let is_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                        let write_timeout=Duration::from_secs(rules.iter().map(|rule|rule.read_timeout_secs).max().unwrap_or(120).clamp(1,86400));
                        let idle_timeout = write_timeout.min(Duration::from_secs(300));
                        let req_idle_timeout = h2_idle_override.unwrap_or_else(|| idle_timeout.min(Duration::from_secs(60)));
                        let first_req_timeout = timeouts.http_header.min(req_idle_timeout);
                        let executor=TrackedExecutor{tasks:tasks.clone(),cancel:cancel.clone()};
                        let context=Arc::new(Context{rules,stun,peer,sni,is_https:true,auth,executor:executor.clone(),admin_listeners});
                        let activity = HttpActivity::new();
                        let activity_svc = activity.clone();
                        let service=service_fn(move |request|{
                            let context=context.clone();
                            let req_guard = activity_svc.begin_request();
                            async move{Ok::<_,Infallible>(handle(request,context,req_guard).await)}
                        });
                        let io = TimedIo::new(tls, idle_timeout);
                        if is_h2 {
                            let mut h2 = hyper::server::conn::http2::Builder::new(executor);
                            h2.timer(TokioTimer::new())
                                .keep_alive_interval(Some(Duration::from_secs(30)))
                                .keep_alive_timeout(Duration::from_secs(15))
                                .max_concurrent_streams(16)
                                .max_send_buf_size(65536)
                                .initial_stream_window_size(65535);
                            let mut conn = std::pin::pin!(h2.serve_connection(TokioIo::new(io), service));
                            tokio::select! {
                                _ = &mut conn => {}
                                _ = activity.wait_idle_timeout(first_req_timeout, req_idle_timeout) => {
                                    conn.as_mut().graceful_shutdown();
                                    let _ = tokio::time::timeout(Duration::from_secs(2), &mut conn).await;
                                }
                            }
                        } else {
                            let mut h1 = hyper::server::conn::http1::Builder::new();
                            h1.timer(TokioTimer::new())
                                .header_read_timeout(timeouts.http_header)
                                .max_buf_size(32768)
                                .half_close(true);
                            let mut conn = std::pin::pin!(h1.serve_connection(TokioIo::new(io), service).with_upgrades());
                            tokio::select! {
                                _ = &mut conn => {}
                                _ = activity.wait_idle_timeout(first_req_timeout, req_idle_timeout) => {
                                    conn.as_mut().graceful_shutdown();
                                    let _ = tokio::time::timeout(Duration::from_secs(2), &mut conn).await;
                                }
                            }
                        }
                        tasks.close();tasks.wait().await;Ok::<(),String>(())
                    };
                    tokio::select!{_=cancel.cancelled()=>{},res=work=>{
                        if let Err(err) = res {
                            crate::logger::log(crate::logger::Level::Debug, "reverse_proxy", &format!("反代连接 {} 结束: {}", peer.ip(), err));
                        }
                    }}
                    cancel.cancel();tasks.close();tasks.wait().await;
                });
            },
        }
    }
    while connections.join_next().await.is_some(){}Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn accept_http_redirect_loop(
    listener: TcpListener,
    port: u16,
    redirect_target_port: u16,
    rules: Arc<Vec<ReverseProxyRule>>,
    global: ConnectionQuota,
    quota: ConnectionQuota,
    peer_quota: PeerQuota,
    fail2ban: Option<Arc<Fail2Ban>>,
    cancel: CancellationToken,
    timeouts: ProxyTimeouts,
) -> Result<(), String> {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = connections.join_next(), if !connections.is_empty() => {},
            accepted = listener.accept() => {
                let (mut stream, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        crate::logger::log(crate::logger::Level::Warn, "reverse_proxy", &format!("HTTP 跳转端口 {} accept 错误: {}", port, e));
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let peer_key = BanKey::from_peer(peer.ip());
                if fail2ban.as_ref().is_some_and(|f| f.is_key_banned(peer_key)) {
                    continue;
                }
                let Some(peer_permit) = peer_quota.try_acquire(peer_key) else { continue };
                let Some(global_permit) = global.try_acquire() else { continue };
                let Some(local_permit) = quota.try_acquire() else { continue };
                let rules = rules.clone();
                let cancel = cancel.child_token();
                connections.spawn(async move {
                    let (_global, _local, _peer) = (global_permit, local_permit, peer_permit);
                    let _cancel = CancelOnDrop(cancel.clone());
                    let work = serve_http_redirect(&mut stream, redirect_target_port, &rules, timeouts.http_header);
                    tokio::select! {
                        _ = cancel.cancelled() => {},
                        _ = work => {},
                    }
                });
            }
        }
    }
    while connections.join_next().await.is_some() {}
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn accept_http_plain_loop(
    listener: TcpListener,
    port: u16,
    rules: Arc<Vec<ReverseProxyRule>>,
    global: ConnectionQuota,
    quota: ConnectionQuota,
    peer_quota: PeerQuota,
    fail2ban: Option<Arc<Fail2Ban>>,
    admin_listeners: Arc<Vec<SocketAddr>>,
    stun: Arc<ArcSwap<BTreeMap<String, String>>>,
    auth: Arc<dyn ProxyAuthorization>,
    cancel: CancellationToken,
    timeouts: ProxyTimeouts,
    h2_idle_override: Option<Duration>,
) -> Result<(), String> {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = connections.join_next(), if !connections.is_empty() => {},
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        crate::logger::log(crate::logger::Level::Warn, "reverse_proxy", &format!("明文反代端口 {} accept 错误: {}", port, e));
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let peer_key = BanKey::from_peer(peer.ip());
                if fail2ban.as_ref().is_some_and(|f| f.is_key_banned(peer_key)) {
                    continue;
                }
                let Some(peer_permit) = peer_quota.try_acquire(peer_key) else { continue };
                let Some(global_permit) = global.try_acquire() else { continue };
                let Some(local_permit) = quota.try_acquire() else { continue };
                let rules = rules.clone();
                let stun = stun.clone();
                let auth = auth.clone();
                let admin_listeners = admin_listeners.clone();
                let cancel = cancel.child_token();
                connections.spawn(async move {
                    let (_global, _local, _peer) = (global_permit, local_permit, peer_permit);
                    let _cancel = CancelOnDrop(cancel.clone());
                    let tasks = TaskTracker::new();
                    let work = async {
                        let write_timeout = Duration::from_secs(
                            rules.iter().map(|rule| rule.read_timeout_secs).max().unwrap_or(120).clamp(1, 86400),
                        );
                        let idle_timeout = write_timeout.min(Duration::from_secs(300));
                        let req_idle_timeout = h2_idle_override.unwrap_or_else(|| idle_timeout.min(Duration::from_secs(60)));
                        let first_req_timeout = timeouts.http_header.min(req_idle_timeout);
                        let executor = TrackedExecutor { tasks: tasks.clone(), cancel: cancel.clone() };
                        let context = Arc::new(Context {
                            rules,
                            stun,
                            peer,
                            sni: None,
                            is_https: false,
                            auth,
                            executor,
                            admin_listeners,
                        });
                        let activity = HttpActivity::new();
                        let activity_svc = activity.clone();
                        let service = service_fn(move |request| {
                            let context = context.clone();
                            let req_guard = activity_svc.begin_request();
                            async move { Ok::<_, Infallible>(handle(request, context, req_guard).await) }
                        });
                        let io = TimedIo::new(stream, idle_timeout);
                        let mut h1 = hyper::server::conn::http1::Builder::new();
                        h1.timer(TokioTimer::new())
                            .header_read_timeout(timeouts.http_header)
                            .max_buf_size(32768)
                            .half_close(true);
                        let mut conn = std::pin::pin!(h1.serve_connection(TokioIo::new(io), service).with_upgrades());
                        tokio::select! {
                            _ = &mut conn => {}
                            _ = activity.wait_idle_timeout(first_req_timeout, req_idle_timeout) => {
                                conn.as_mut().graceful_shutdown();
                                let _ = tokio::time::timeout(Duration::from_secs(2), &mut conn).await;
                            }
                        }
                        tasks.close();
                        tasks.wait().await;
                        Ok::<(), String>(())
                    };
                    tokio::select! {
                        _ = cancel.cancelled() => {},
                        res = work => {
                            if let Err(err) = res {
                                crate::logger::log(crate::logger::Level::Debug, "reverse_proxy", &format!("明文反代连接 {} 结束: {}", peer.ip(), err));
                            }
                        }
                    }
                    cancel.cancel();
                    tasks.close();
                    tasks.wait().await;
                });
            }
        }
    }
    while connections.join_next().await.is_some() {}
    Ok(())
}

async fn serve_http_redirect(
    stream: &mut TcpStream,
    redirect_target_port: u16,
    rules: &[ReverseProxyRule],
    header_timeout: Duration,
) {
    let rules = Arc::new(rules.to_vec());
    let service = service_fn(move |request: Request<Incoming>| {
        let rules = rules.clone();
        async move {
            let response = (|| {
                let authority = match authority(&request) {
                    Ok(value) => value,
                    Err(status) => return empty(status),
                };
                let Ok(authority) = authority.parse::<http::uri::Authority>() else {
                    return empty(StatusCode::BAD_REQUEST);
                };
                let host = authority.host().trim_matches(['[', ']']);
                let req_path = request.uri().path();
                if !is_canonical_request_path(req_path) {
                    return empty(StatusCode::BAD_REQUEST);
                }
                let allow_portal =
                    matches!(req_path, GATE_LOGIN_PATH | GATE_LOGOUT_PATH) && has_gated_rule_for_host(&rules, host);
                if !allow_portal && match_rule(&rules, host, req_path).is_none() {
                    return empty(StatusCode::NOT_FOUND);
                }
                let path = request.uri().path_and_query().map(|path| path.as_str()).unwrap_or("/");
                let location = format_https_redirect_location(host, path, redirect_target_port);
                Response::builder()
                    .status(StatusCode::PERMANENT_REDIRECT)
                    .header(header::LOCATION, location)
                    .body(Body::empty())
                    .unwrap_or_else(|_| empty(StatusCode::BAD_REQUEST))
            })();
            Ok::<_, Infallible>(response)
        }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .keep_alive(false)
        .timer(TokioTimer::new())
        .header_read_timeout(header_timeout.min(Duration::from_secs(10)))
        .max_buf_size(8192);
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        builder.serve_connection(TokioIo::new(stream), service),
    )
    .await;
}

async fn sniff(
    stream: &mut TcpStream,
    redirect_target_port: u16,
    rules: &[ReverseProxyRule],
    header_timeout: Duration,
) -> Result<bool, String> {
    let mut byte = [0];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.peek(&mut byte))
        .await
        .map_err(|_| "协议嗅探超时")?
        .map_err(|_| "协议嗅探失败")?;
    if n == 0 {
        return Err("空连接".into());
    }
    if byte[0] == 0x16 {
        return Ok(true);
    }
    serve_http_redirect(stream, redirect_target_port, rules, header_timeout).await;
    Ok(false)
}

fn empty(status:StatusCode)->Response<Body>{Response::builder().status(status).body(Body::empty()).unwrap()}
fn clean_headers(headers:&mut HeaderMap){
    let nominated:Vec<_>=headers.get_all(header::CONNECTION).iter().filter_map(|value|value.to_str().ok()).flat_map(|value|value.split(',')).map(|name|name.trim().to_string()).collect();
    for name in nominated{headers.remove(name);}for name in HOP_BY_HOP_HEADERS{headers.remove(*name);}
}
fn custom_headers(headers:&mut HeaderMap,remove:&[String],set:&BTreeMap<String,String>)->Result<(),String>{
    for key in remove{headers.remove(key);}
    for (key,value) in set {
        if HOP_BY_HOP_HEADERS.contains(&key.to_ascii_lowercase().as_str())||key.eq_ignore_ascii_case("content-length")||key.eq_ignore_ascii_case("host"){return Err("禁止通过自定义头覆盖协议控制字段".into());}
        let key=http::HeaderName::from_bytes(key.as_bytes()).map_err(|_|"自定义头名称无效")?;let value=HeaderValue::from_str(value).map_err(|_|"自定义头值无效")?;headers.insert(key,value);
    }Ok(())
}
fn authority(request:&Request<Incoming>)->Result<String,StatusCode>{
    if request.version()==Version::HTTP_2 && request.uri().scheme_str()!=Some("https"){return Err(StatusCode::BAD_REQUEST);}
    if request.headers().get_all(header::HOST).iter().count()>1{return Err(StatusCode::BAD_REQUEST);}
    let host=request.headers().get(header::HOST).map(|v|v.to_str().map_err(|_|StatusCode::BAD_REQUEST)).transpose()?;
    let uri_host=request.uri().authority().map(|a|a.as_str());
    if request.version()!=Version::HTTP_2&&uri_host.is_some(){return Err(StatusCode::BAD_REQUEST);}
    if let (Some(a),Some(b))=(host,uri_host){if !a.eq_ignore_ascii_case(b){return Err(StatusCode::MISDIRECTED_REQUEST);}}
    let value=uri_host.or(host).ok_or(StatusCode::BAD_REQUEST)?;
    if crate::web::boundary::origin_authority(&format!("https://{value}")).is_none(){return Err(StatusCode::BAD_REQUEST);}
    Ok(value.into())
}
fn is_gateway_cookie_name(name: &str) -> bool {
    let clean = name.trim();
    clean == "vane_session" || clean == "vane_entry" || clean == PROXY_GATE_COOKIE_NAME
}

fn accepts_html(headers: &HeaderMap) -> bool {
    if let Some(mode) = headers.get("sec-fetch-mode").and_then(|v| v.to_str().ok()) {
        if mode != "navigate" {
            return false;
        }
    }
    if headers
        .get("x-requested-with")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("xmlhttprequest"))
    {
        return false;
    }
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("text/html"))
}

fn gate_html_response(status: StatusCode, html: String, is_head: bool) -> Response<Body> {
    let len = html.len();
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CONTENT_LENGTH, len)
        .header(header::CACHE_CONTROL, "no-store")
        .header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        )
        .header(header::X_FRAME_OPTIONS, "DENY")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::REFERRER_POLICY, "no-referrer")
        .body(if is_head { Body::empty() } else { Body::from(html) })
        .unwrap_or_else(|_| empty(StatusCode::INTERNAL_SERVER_ERROR))
}

fn resolve_portal_allowed_users(
    rules: &[ReverseProxyRule],
    host: &str,
    safe_next: &str,
    peer: IpAddr,
) -> Result<Vec<String>, StatusCode> {
    let next_path_only = safe_next.split(['?', '#']).next().unwrap_or("/");
    if let Some(target_rule) = match_rule(rules, host, next_path_only) {
        if target_rule.auth_gate {
            if !check_rule_cidr_access(target_rule, peer) {
                return Err(StatusCode::FORBIDDEN);
            }
            return Ok(target_rule.auth_gate_users.clone());
        }
    }
    let clean_host = clean_host_only(host);
    let mut any_cidr_ok = false;
    let mut union = Vec::new();
    for r in rules.iter().filter(|r| r.auth_gate && host_matches_rule(r, &clean_host)) {
        if !check_rule_cidr_access(r, peer) {
            continue;
        }
        any_cidr_ok = true;
        for u in &r.auth_gate_users {
            if !union.contains(u) {
                union.push(u.clone());
            }
        }
    }
    if !any_cidr_ok {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(union)
}

fn has_valid_same_origin(headers: &HeaderMap, auth: &dyn ProxyAuthorization, authority: &str) -> bool {
    if headers.get("sec-fetch-site").is_some_and(|v| v == "cross-site") {
        return false;
    }
    headers.get_all(header::ORIGIN).iter().count() == 1
        && headers
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|origin| auth.trusted_origin(origin, authority))
}

async fn handle_gate_portal(
    request: Request<Incoming>,
    context: Arc<Context>,
    authority: &str,
    host: &str,
) -> Response<Body> {
    let path = request.uri().path();
    if path == GATE_LOGIN_PATH {
        match *request.method() {
            Method::GET | Method::HEAD => {
                let pairs = parse_query_pairs(request.uri().query().unwrap_or(""));
                let safe_next = sanitize_next_path(pairs.get("next").map(String::as_str).unwrap_or("/"));
                let allowed = match resolve_portal_allowed_users(&context.rules, host, &safe_next, context.peer.ip()) {
                    Ok(u) => u,
                    Err(status) => return empty(status),
                };
                if !allowed.is_empty()
                    && context
                        .auth
                        .gate_session(request.headers(), host, &allowed, context.peer.ip())
                        .is_some()
                {
                    return Response::builder()
                        .status(StatusCode::SEE_OTHER)
                        .header(header::LOCATION, &safe_next)
                        .header(header::CACHE_CONTROL, "no-store")
                        .body(Body::empty())
                        .unwrap_or_else(|_| empty(StatusCode::INTERNAL_SERVER_ERROR));
                }
                let html = render_gate_login_html(host, &safe_next, None);
                gate_html_response(StatusCode::OK, html, request.method() == Method::HEAD)
            }
            Method::POST => {
                if !has_valid_same_origin(request.headers(), context.auth.as_ref(), authority) {
                    return empty(StatusCode::FORBIDDEN);
                }
                let body_bytes = match tokio::time::timeout(
                    Duration::from_secs(5),
                    Limited::new(request.into_body(), 4096).collect(),
                )
                .await
                {
                    Ok(Ok(collected)) => collected.to_bytes(),
                    Ok(Err(_)) => return empty(StatusCode::PAYLOAD_TOO_LARGE),
                    Err(_) => return empty(StatusCode::REQUEST_TIMEOUT),
                };
                let form = parse_query_pairs(&String::from_utf8_lossy(&body_bytes));
                let username = form.get("username").cloned().unwrap_or_default();
                let password = form.get("password").cloned().unwrap_or_default();
                let safe_next = sanitize_next_path(form.get("next").map(String::as_str).unwrap_or("/"));
                let allowed = match resolve_portal_allowed_users(&context.rules, host, &safe_next, context.peer.ip()) {
                    Ok(u) => u,
                    Err(status) => return empty(status),
                };
                if allowed.is_empty() {
                    let html = render_gate_login_html(
                        host,
                        &safe_next,
                        Some("此规则尚未授权任何独立门禁账号，请先在 Vane 控制台配置"),
                    );
                    return gate_html_response(StatusCode::FORBIDDEN, html, false);
                }
                match context
                    .auth
                    .gate_login(host.to_string(), allowed, username, password, context.peer.ip())
                    .await
                {
                    Ok((token, ttl_secs)) => {
                        let cookie = format!(
                            "{PROXY_GATE_COOKIE_NAME}={token}; Path=/; Max-Age={ttl_secs}; HttpOnly; Secure; SameSite=Lax"
                        );
                        Response::builder()
                            .status(StatusCode::SEE_OTHER)
                            .header(header::LOCATION, &safe_next)
                            .header(header::SET_COOKIE, cookie)
                            .header(header::CACHE_CONTROL, "no-store")
                            .header(header::REFERRER_POLICY, "no-referrer")
                            .body(Body::empty())
                            .unwrap_or_else(|_| empty(StatusCode::INTERNAL_SERVER_ERROR))
                    }
                    Err((status, msg)) => {
                        let html = render_gate_login_html(host, &safe_next, Some(&msg));
                        gate_html_response(status, html, false)
                    }
                }
            }
            _ => empty(StatusCode::METHOD_NOT_ALLOWED),
        }
    } else if path == GATE_LOGOUT_PATH {
        match *request.method() {
            Method::GET | Method::HEAD => {
                gate_html_response(StatusCode::OK, render_gate_logout_html(host), request.method() == Method::HEAD)
            }
            Method::POST => {
                if !has_valid_same_origin(request.headers(), context.auth.as_ref(), authority) {
                    return empty(StatusCode::FORBIDDEN);
                }
                context.auth.gate_logout(request.headers());
                let clear_cookie =
                    format!("{PROXY_GATE_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax");
                Response::builder()
                    .status(StatusCode::SEE_OTHER)
                    .header(header::LOCATION, GATE_LOGIN_PATH)
                    .header(header::SET_COOKIE, clear_cookie)
                    .header(header::CACHE_CONTROL, "no-store")
                    .header(header::REFERRER_POLICY, "no-referrer")
                    .body(Body::empty())
                    .unwrap_or_else(|_| empty(StatusCode::INTERNAL_SERVER_ERROR))
            }
            _ => empty(StatusCode::METHOD_NOT_ALLOWED),
        }
    } else {
        empty(StatusCode::NOT_FOUND)
    }
}

fn remove_gateway_cookie(headers: &mut HeaderMap) {
    let cookies = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .map(str::trim)
        .filter(|cookie| !cookie.is_empty() && cookie.split_once('=').is_none_or(|(key, _)| !is_gateway_cookie_name(key)))
        .map(str::to_owned)
        .collect::<Vec<_>>()
        .join("; ");
    headers.remove(header::COOKIE);
    if !cookies.is_empty() {
        if let Ok(value) = HeaderValue::from_str(&cookies) {
            headers.insert(header::COOKIE, value);
        }
    }
}
fn response_headers(headers: &mut HeaderMap, rule: &ReverseProxyRule) -> Result<(), String> {
    clean_headers(headers);
    custom_headers(headers, &rule.response_headers_remove, &rule.response_headers_set)?;
    let cookies: Vec<_> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter(|v| {
            v.to_str().ok().is_some_and(|raw| {
                raw.split_once('=').is_none_or(|(name, _)| !is_gateway_cookie_name(name))
            })
        })
        .cloned()
        .collect();
    headers.remove(header::SET_COOKIE);
    for cookie in cookies {
        headers.append(header::SET_COOKIE, cookie);
    }
    Ok(())
}

async fn handle(request: Request<Incoming>, context: Arc<Context>, req_guard: ActiveRequestGuard) -> Response<Body> {
    let is_h2 = request.version() == Version::HTTP_2;
    let mut resp = handle_inner(request, context, req_guard).await;
    if !is_h2 && matches!(resp.status(), StatusCode::FORBIDDEN | StatusCode::MISDIRECTED_REQUEST) {
        resp.headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    resp
}

async fn handle_inner(mut request: Request<Incoming>, context: Arc<Context>, req_guard: ActiveRequestGuard) -> Response<Body> {
    let authority = match authority(&request) {
        Ok(value) => value,
        Err(status) => return empty(status),
    };
    let parsed: http::uri::Authority = match authority.parse() {
        Ok(value) => value,
        Err(_) => return empty(StatusCode::BAD_REQUEST),
    };
    let host = parsed.host().trim_matches(['[', ']']);
    if context.sni.as_ref().is_some_and(|sni| !sni.eq_ignore_ascii_case(host)) {
        return empty(StatusCode::MISDIRECTED_REQUEST);
    }
    if !is_canonical_request_path(request.uri().path()) {
        return empty(StatusCode::BAD_REQUEST);
    }
    if context.is_https
        && context.auth.gate_portal_enabled()
        && matches!(request.uri().path(), GATE_LOGIN_PATH | GATE_LOGOUT_PATH)
        && has_gated_rule_for_host(&context.rules, host)
    {
        return handle_gate_portal(request, context, &authority, host).await;
    }
    let Some(rule) = match_rule(&context.rules, host, request.uri().path()) else {
        return empty(StatusCode::NOT_FOUND);
    };
    if !context.is_https && rule.auth_gate {
        return empty(StatusCode::FORBIDDEN);
    }
    if !check_rule_cidr_access(rule, context.peer.ip()) {
        return empty(StatusCode::FORBIDDEN);
    }
    let upgrade = request
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"));
    if upgrade && rule.mode != "proxy" {
        return empty(StatusCode::BAD_REQUEST);
    }
    let gate_sess = if rule.auth_gate {
        context
            .auth
            .gate_session(request.headers(), host, &rule.auth_gate_users, context.peer.ip())
    } else {
        None
    };
    let session = if rule.auth_gate {
        gate_sess.or_else(|| context.auth.session(request.headers(), context.peer.ip()))
    } else {
        None
    };
    if rule.auth_gate && session.is_none() && !(upgrade && rule.mode == "proxy") {
        if context.auth.gate_portal_enabled()
            && request.method() == Method::GET
            && accepts_html(request.headers())
        {
            let raw_next = request.uri().path_and_query().map(|v| v.as_str()).unwrap_or("/");
            let safe_next = sanitize_next_path(raw_next);
            let loc = format!("{GATE_LOGIN_PATH}?next={}", percent_encode_query(&safe_next));
            return Response::builder()
                .status(StatusCode::FOUND)
                .header(header::LOCATION, loc)
                .header(header::CACHE_CONTROL, "no-store")
                .header(header::VARY, "Accept, Cookie")
                .body(Body::empty())
                .unwrap_or_else(|_| empty(StatusCode::UNAUTHORIZED));
        }
        return Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::empty())
            .unwrap_or_else(|_| empty(StatusCode::UNAUTHORIZED));
    }
    if rule.auth_gate
        && !matches!(*request.method(), Method::GET | Method::HEAD | Method::OPTIONS)
        && !has_valid_same_origin(request.headers(), context.auth.as_ref(), &authority)
    {
        return empty(StatusCode::FORBIDDEN);
    }
    let is_head = request.method() == Method::HEAD;
    if rule.mode == "static" {
        let mut response = Response::builder()
            .status(rule.static_status)
            .header(header::CONTENT_TYPE, &rule.static_content_type)
            .header(header::CONTENT_LENGTH, rule.static_body.len())
            .body(if is_head { Body::empty() } else { Body::from(rule.static_body.clone()) })
            .unwrap_or_else(|_| empty(StatusCode::INTERNAL_SERVER_ERROR));
        if response_headers(response.headers_mut(), rule).is_err() {
            return empty(StatusCode::INTERNAL_SERVER_ERROR);
        }
        return response;
    }
    if rule.mode == "redirect" {
        let Some(location) = render_redirect_location_safe(
            &rule.redirect_url,
            request.uri().path_and_query().map(|v| v.as_str()).unwrap_or("/"),
            &context.stun.load(),
        ) else {
            return empty(StatusCode::SERVICE_UNAVAILABLE);
        };
        let mut response = Response::builder()
            .status(rule.redirect_code)
            .header(header::LOCATION, location)
            .body(Body::empty())
            .unwrap_or_else(|_| empty(StatusCode::BAD_GATEWAY));
        if response_headers(response.headers_mut(), rule).is_err() {
            return empty(StatusCode::INTERNAL_SERVER_ERROR);
        }
        return response;
    }
    if request.method() == Method::CONNECT {
        return empty(StatusCode::METHOD_NOT_ALLOWED);
    }
    if upgrade && !rule.websocket {
        return empty(StatusCode::FORBIDDEN);
    }
    let mut websocket_session=None;
    let original_path = if rule.auth_gate {
        let mut clean_query=Vec::new();let mut ticket=None;
        for part in request.uri().query().unwrap_or("").split('&').filter(|part|!part.is_empty()){
            if let Some(value)=part.strip_prefix("vane_ticket="){if ticket.replace(value.to_string()).is_some(){return empty(StatusCode::BAD_REQUEST);}}else{clean_query.push(part.to_string());}
        }
        let path=if clean_query.is_empty(){request.uri().path().to_string()}else{format!("{}?{}",request.uri().path(),clean_query.join("&"))};
        if upgrade {
            if request.version()!=Version::HTTP_11||request.method()!=Method::GET || request.headers().contains_key(header::TRANSFER_ENCODING) || request.headers().get(header::CONTENT_LENGTH).is_some_and(|value|value.as_bytes()!=b"0"){return empty(StatusCode::BAD_REQUEST);}
            let valid_connection=request.headers().get_all(header::CONNECTION).iter().filter_map(|v|v.to_str().ok()).any(|v|v.split(',').any(|item|item.trim().eq_ignore_ascii_case("upgrade")));
            if !valid_connection||request.headers().get_all(header::ORIGIN).iter().count()!=1{return empty(StatusCode::FORBIDDEN);}
            let Some(origin)=request.headers().get(header::ORIGIN).and_then(|v|v.to_str().ok())else{return empty(StatusCode::FORBIDDEN)};
            if !context.auth.trusted_origin(origin,&authority){return empty(StatusCode::FORBIDDEN);}
            let target=format!("{authority}{path}");
            websocket_session = gate_sess.or_else(|| {
                ticket
                    .as_ref()
                    .and_then(|ticket| context.auth.websocket_ticket(ticket, &target, context.peer.ip()))
            });
            if websocket_session.is_none(){return empty(StatusCode::UNAUTHORIZED);}
        }
        path
    } else {
        if upgrade {
            if request.version()!=Version::HTTP_11||request.method()!=Method::GET || request.headers().contains_key(header::TRANSFER_ENCODING) || request.headers().get(header::CONTENT_LENGTH).is_some_and(|value|value.as_bytes()!=b"0"){return empty(StatusCode::BAD_REQUEST);}
            let valid_connection=request.headers().get_all(header::CONNECTION).iter().filter_map(|v|v.to_str().ok()).any(|v|v.split(',').any(|item|item.trim().eq_ignore_ascii_case("upgrade")));
            if !valid_connection{return empty(StatusCode::BAD_REQUEST);}
        }
        request.uri().path_and_query().map(|v|v.as_str()).unwrap_or("/").to_string()
    };
    let timeout=Duration::from_secs(rule.read_timeout_secs.clamp(1,86400));
    let limit=if rule.max_body_mb==0{None}else{Some(rule.max_body_mb.saturating_mul(1024*1024))};
    if request.headers().get(header::CONTENT_LENGTH).and_then(|v|v.to_str().ok()).and_then(|v|v.parse::<u64>().ok()).zip(limit).is_some_and(|(length,limit)|length>limit){return empty(StatusCode::PAYLOAD_TOO_LARGE);}
    let uri:Uri=match rule.upstream.parse(){Ok(uri)=>uri,Err(_)=>return empty(StatusCode::BAD_GATEWAY)};
    let socket=match tokio::time::timeout(
        Duration::from_secs(15),
        super::proxy_io::upstream_with_admin_listeners(rule, &uri, &context.admin_listeners),
    ).await{
        Ok(Ok(stream))=>stream,
        Ok(Err(e))=>{crate::logger::log(crate::logger::Level::Warn,"reverse_proxy",&format!("连接上游 {} 失败: {}", rule.host, e));return empty(StatusCode::BAD_GATEWAY);}
        Err(_)=>{crate::logger::log(crate::logger::Level::Warn,"reverse_proxy",&format!("连接上游 {} 超时", rule.host));return empty(StatusCode::BAD_GATEWAY);}
    };
    let downstream_upgrade=upgrade.then(||hyper::upgrade::on(&mut request));
    let rewritten=rewrite_request_path(&original_path,rule);
    let base=uri.path().trim_end_matches('/');let mut path=format!("{base}{rewritten}");
    if let Some(query)=uri.query(){path.push(if path.contains('?'){'&'}else{'?'});path.push_str(query);}
    let (mut parts,incoming)=request.into_parts();parts.uri=match path.parse(){Ok(uri)=>uri,Err(_)=>return empty(StatusCode::BAD_REQUEST)};parts.version=Version::HTTP_11;
    clean_headers(&mut parts.headers);
    let upstream_host=if rule.upstream_host_header.is_empty(){uri.authority().map(|a|a.as_str()).unwrap_or("")}else{&rule.upstream_host_header};
    if let Ok(value)=HeaderValue::from_str(upstream_host){parts.headers.insert(header::HOST,value);}else{return empty(StatusCode::INTERNAL_SERVER_ERROR);}
    let peer_ip = context.peer.ip().to_string();
    let forwarded_proto = if context.is_https { "https" } else { "http" };
    if rule.sanitize_forwarded_headers {
        let forged:Vec<_>=parts.headers.keys().filter(|key|key.as_str()=="forwarded"||key.as_str().starts_with("x-forwarded-")||key.as_str()=="x-real-ip").cloned().collect();
        for key in forged{parts.headers.remove(key);}
        for (key,value) in [("x-real-ip",peer_ip.as_str()),("x-forwarded-for",peer_ip.as_str()),("x-forwarded-proto",forwarded_proto),("x-forwarded-host",authority.as_str())]{
            let Ok(value)=HeaderValue::from_str(value)else{return empty(StatusCode::INTERNAL_SERVER_ERROR)};parts.headers.insert(http::HeaderName::from_static(key),value);
        }
    } else {
        let prior_xff: Vec<_> = parts.headers.get_all("x-forwarded-for").iter().filter_map(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect();
        let next_xff = if prior_xff.is_empty() { peer_ip.clone() } else { format!("{}, {}", prior_xff.join(", "), peer_ip) };
        if let Ok(v) = HeaderValue::from_str(&next_xff) { parts.headers.insert(http::HeaderName::from_static("x-forwarded-for"), v); }
        if !parts.headers.contains_key("x-real-ip") {
            if let Ok(v) = HeaderValue::from_str(&peer_ip) { parts.headers.insert(http::HeaderName::from_static("x-real-ip"), v); }
        }
        if !parts.headers.contains_key("x-forwarded-proto") {
            parts.headers.insert(http::HeaderName::from_static("x-forwarded-proto"), HeaderValue::from_static(forwarded_proto));
        }
        if !parts.headers.contains_key("x-forwarded-host") {
            if let Ok(v) = HeaderValue::from_str(&authority) { parts.headers.insert(http::HeaderName::from_static("x-forwarded-host"), v); }
        }
    }
    remove_gateway_cookie(&mut parts.headers);
    let gateway_bearer=parts.headers.get(header::AUTHORIZATION).and_then(|value|value.to_str().ok()).and_then(|value|value.strip_prefix("Bearer "))
        .is_some_and(|token|session==Some(crate::security::auth::SessionStore::token_digest(token)));
    if gateway_bearer{parts.headers.remove(header::AUTHORIZATION);}
    if custom_headers(&mut parts.headers,&rule.request_headers_remove,&rule.request_headers_set).is_err(){return empty(StatusCode::INTERNAL_SERVER_ERROR);}
    if upgrade{parts.headers.insert(header::CONNECTION,HeaderValue::from_static("upgrade"));parts.headers.insert(header::UPGRADE,HeaderValue::from_static("websocket"));}
    let exceeded=Arc::new(AtomicBool::new(false));let body=Body::new(StreamBody::new(incoming,limit,timeout,exceeded.clone(),None));
    let (mut sender,driver)=match hyper::client::conn::http1::handshake(TokioIo::new(TimedIo::new(socket,timeout))).await{
        Ok(value)=>value,
        Err(e)=>{crate::logger::log(crate::logger::Level::Warn,"reverse_proxy",&format!("上游 {} HTTP 握手失败: {}", rule.host, e));return empty(StatusCode::BAD_GATEWAY);}
    };
    let cancel=context.executor.cancel.clone();let task=context.executor.tasks.spawn(async move{tokio::select!{_=cancel.cancelled()=>{},_=driver.with_upgrades()=>{}}});
    let driver=Driver(task.abort_handle());
    let mut response=match tokio::time::timeout(timeout,sender.send_request(Request::from_parts(parts,body))).await{
        Ok(Ok(response))=>response,
        Ok(Err(e))=>{
            if exceeded.load(Ordering::Relaxed){return empty(StatusCode::PAYLOAD_TOO_LARGE);}
            crate::logger::log(crate::logger::Level::Warn,"reverse_proxy",&format!("转发到上游 {} 失败: {}", rule.host, e));
            return empty(StatusCode::BAD_GATEWAY);
        }
        Err(_)=>return empty(if exceeded.load(Ordering::Relaxed){StatusCode::PAYLOAD_TOO_LARGE}else{StatusCode::BAD_GATEWAY}),
    };
    if response.status()==StatusCode::SWITCHING_PROTOCOLS {
        if !upgrade||response.headers().get(header::UPGRADE).and_then(|v|v.to_str().ok()).is_none_or(|v|!v.eq_ignore_ascii_case("websocket")){return empty(StatusCode::BAD_GATEWAY);}
        let upstream_upgrade=hyper::upgrade::on(&mut response);let downstream_upgrade=downstream_upgrade.unwrap();let auth=context.auth.clone();let cancel=context.executor.cancel.clone();
        context.executor.tasks.spawn(async move{
            let _driver=driver;
            let tunnels=tokio::time::timeout(Duration::from_secs(10),async{tokio::try_join!(downstream_upgrade,upstream_upgrade)}).await;
            if let Ok(Ok((downstream,upstream)))=tunnels{
                let mut downstream=TimedIo::new(TokioIo::new(downstream),timeout);let mut upstream=TimedIo::new(TokioIo::new(upstream),timeout);
                let tunnel=tokio::io::copy_bidirectional(&mut downstream,&mut upstream);tokio::pin!(tunnel);
                if let Some(session) = websocket_session {
                    let mut check=tokio::time::interval(Duration::from_secs(1));
                    loop{tokio::select!{_=cancel.cancelled()=>break,_=&mut tunnel=>break,_=check.tick()=>if !auth.session_alive(&session){break;}}}
                } else {
                    tokio::select!{_=cancel.cancelled()=>{},_=&mut tunnel=>{}}
                }
            }
        });
        let (mut parts,_)=response.into_parts();if response_headers(&mut parts.headers,rule).is_err(){return empty(StatusCode::BAD_GATEWAY);}
        parts.headers.insert(header::CONNECTION,HeaderValue::from_static("upgrade"));parts.headers.insert(header::UPGRADE,HeaderValue::from_static("websocket"));
        return Response::from_parts(parts,Body::empty());
    }
    let (mut parts,body)=response.into_parts();if response_headers(&mut parts.headers,rule).is_err(){return empty(StatusCode::BAD_GATEWAY);}
    Response::from_parts(parts,Body::new(StreamBody::with_activity(body,None,timeout,Arc::new(AtomicBool::new(false)),Some(driver),Some(req_guard))))
}

#[cfg(test)]
#[path = "reverse_proxy_tests.rs"]
mod protocol_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_matching_and_path_stripping() {
        let mut r1 = ReverseProxyRule {
            host: "nas.example.com".into(),
            path_prefix: "/".into(),
            upstream: "http://192.168.1.10:5000".into(),
            ..Default::default()
        };
        let mut r2 = ReverseProxyRule {
            host: "nas.example.com".into(),
            path_prefix: "/qb".into(),
            strip_prefix: true,
            upstream: "http://192.168.1.10:8080".into(),
            ..Default::default()
        };
        r1.enabled = true;
        r2.enabled = true;
        let rules = vec![r1, r2];
        let matched = match_rule(&rules, "NAS.example.com:8443", "/qb/api/v2").unwrap();
        assert_eq!(matched.path_prefix, "/qb");
        assert_eq!(rewrite_request_path("/qb/api/v2", matched), "/api/v2");
        assert!(!path_matches_prefix("/apiv2", "/api"));
        assert!(path_matches_prefix("/api/v2", "/api"));
        assert!(path_matches_prefix("/api", "/api/"));
    }
}
