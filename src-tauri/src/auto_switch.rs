//! 额度不足自动切换。
//!
//! 后台线程按设定间隔查询「当前登录」的额度；任一额度窗口（提示次数 / 使用时长 /
//! 模型 Token 池）的剩余百分比低于阈值时，在其余存档账号里挑剩余额度最高、且够用
//! （不低于阈值，并比当前账号多出安全余量）的一个，走与手动切换完全相同的流程切过去。

use crate::quota::{QuotaItem, QuotaOverview};
use crate::store::{self, Account, Paths};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};

/// 目标账号至少要比当前账号多出的剩余百分点，避免在两个都见底的账号之间来回跳
const MARGIN_PCT: f64 = 10.0;
/// 候选账号额度的缓存时效
const CACHE_TTL: Duration = Duration::from_secs(5 * 60);
/// 逐个查询候选账号额度之间的间隔，避免触发服务端频控
const CANDIDATE_GAP: Duration = Duration::from_millis(1500);
/// 启动后首次检测的延迟
const FIRST_DELAY: Duration = Duration::from_secs(20);
/// 后台线程查看是否到点的粒度
const TICK: Duration = Duration::from_secs(1);

static NEXT_AT_MS: AtomicI64 = AtomicI64::new(0);
static RUNNING: AtomicBool = AtomicBool::new(false);
static CACHE: OnceLock<Mutex<HashMap<String, (Instant, Option<f64>)>>> = OnceLock::new();
static LAST: Mutex<Option<Report>> = Mutex::new(None);

type CandidateCache = HashMap<String, (Instant, Option<f64>)>;

/// 锁一旦被 panic 毒化就取不出值了，这里一律取出内部值继续用
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    match m.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn cache() -> &'static Mutex<CandidateCache> {
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct Report {
    /// ok | unknown | switched | already_active | stale | low_waiting | low_no_candidate | check_failed | failed
    pub status: String,
    /// 本地时间
    pub at: String,
    pub threshold: f64,
    pub current: Option<String>,
    pub current_remaining: Option<f64>,
    pub target_id: Option<String>,
    pub target: Option<String>,
    pub target_remaining: Option<f64>,
    /// hot | restart | cold
    pub mode: Option<String>,
    pub killed: bool,
    pub launched: bool,
    pub preserved_as: Option<String>,
    pub error: Option<String>,
}

impl Report {
    fn with_status(mut self, status: &str) -> Self {
        self.status = status.to_string();
        self
    }

    fn with_error(self, status: &str, err: &str) -> Self {
        Self { error: Some(err.to_string()), ..self.with_status(status) }
    }
}

fn unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn now_str() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

/// 单项额度还剩百分之几
fn item_remaining_pct(it: &QuotaItem) -> Option<f64> {
    if let Some(p) = it.percent_used {
        return p.is_finite().then(|| (100.0 - p).clamp(0.0, 100.0));
    }
    match (it.total, it.remaining) {
        (Some(t), Some(r)) if t.is_finite() && r.is_finite() && t > 0.0 => Some((r / t * 100.0).clamp(0.0, 100.0)),
        _ => None,
    }
}

fn tighten(min: &mut Option<f64>, rem: f64) {
    *min = Some(match *min {
        Some(m) => m.min(rem),
        None => rem,
    });
}

/// 账号「最紧张」的那项额度还剩百分之几；没有任何可量化的额度时返回 None
pub(crate) fn min_remaining_pct(ov: &QuotaOverview) -> Option<f64> {
    let mut min: Option<f64> = None;
    for it in &ov.items {
        if let Some(rem) = item_remaining_pct(it) {
            tighten(&mut min, rem);
        }
    }
    if min.is_none() {
        if let Some(p) = ov.percent_used {
            if p.is_finite() {
                tighten(&mut min, (100.0 - p).clamp(0.0, 100.0));
            }
        }
    }
    min
}

/// 目标账号至少需要这么多剩余额度：自身不能已低于阈值，且要比当前账号多出安全余量
pub(crate) fn required_remaining(threshold: f64, current: f64) -> f64 {
    threshold.max(current + MARGIN_PCT)
}

struct Candidate {
    id: String,
    name: String,
    remaining: f64,
}

/// 在除当前账号之外的存档里，找出可量化额度中剩余最多的一个（不判断是否够用）
fn pick_best(paths: &Paths, accounts: &[Account], active_idx: Option<usize>) -> Option<Candidate> {
    let mut cache = lock(cache());
    cache.retain(|id, _| accounts.iter().any(|a| a.id == *id));
    let mut best: Option<Candidate> = None;
    let mut fetched = false;
    for (i, acc) in accounts.iter().enumerate() {
        if Some(i) == active_idx
            || !store::is_logged_in(&acc.credentials)
            || store::account_jwt_expired(&acc.credentials, &paths.home)
        {
            continue;
        }
        let cached = cache
            .get(&acc.id)
            .filter(|(at, _)| at.elapsed() < CACHE_TTL)
            .map(|(_, rem)| *rem);
        let rem = match cached {
            Some(rem) => rem,
            None => {
                if fetched {
                    std::thread::sleep(CANDIDATE_GAP);
                }
                fetched = true;
                let rem = store::account_quota(paths, &acc.id).ok().and_then(|q| min_remaining_pct(&q));
                cache.insert(acc.id.clone(), (Instant::now(), rem));
                rem
            }
        };
        let Some(rem) = rem else { continue; };
        if best.as_ref().map_or(true, |b| rem > b.remaining) {
            best = Some(Candidate { id: acc.id.clone(), name: acc.name.clone(), remaining: rem });
        }
    }
    best
}

/// 执行一次检测（必要时切换）。未登录时没有可做的事，返回 Ok(None)。
/// 本函数不看「自动切换」开关：后台线程据此决定是否调用；设置页「立即检测」与 CLI 始终执行。
pub fn check_once() -> Result<Option<Report>, String> {
    let paths = Paths::detect();
    let settings = store::load_settings(&paths);
    let threshold = settings.auto_switch_threshold();
    let mut rep = Report { at: now_str(), threshold, ..Default::default() };

    let live = match store::read_live(&paths)? {
        Some(v) if store::is_logged_in(&v) => v,
        _ => return Ok(None),
    };
    let live_hash = store::canonical_hash(&live);
    let accounts = store::list_accounts(&paths)?;
    let active_idx = store::find_same_login(&live, &live_hash, &accounts, &paths.home);
    rep.current = Some(match active_idx {
        Some(i) => accounts[i].name.clone(),
        // 未入库的登录：用身份信息当名字
        None => crate::zcrypto::account_identity(&live, &paths.home)
            .label()
            .unwrap_or_else(|| "ZCode".to_string()),
    });
    // 凭据里还留着解不开的密文时，查额度只会得到一个误导性的「Token 已过期」，不如直接说明白
    if crate::zcrypto::has_opaque_encrypted(&live) {
        return Ok(Some(rep.with_error("check_failed", &crate::i18n::tr("err.live.undecryptable"))));
    }

    // 额度查询走网络，放在账号库锁之外
    let quota = match store::live_quota(&paths) {
        Ok(q) => q,
        Err(e) => return Ok(Some(rep.with_error("check_failed", &e))),
    };
    let remaining = match min_remaining_pct(&quota) {
        Some(r) => r,
        None => return Ok(Some(rep.with_status("unknown"))),
    };
    rep.current_remaining = Some(round1(remaining));
    if remaining >= threshold {
        return Ok(Some(rep.with_status("ok")));
    }

    let target = match pick_best(&paths, &accounts, active_idx) {
        Some(c) if c.remaining >= required_remaining(threshold, remaining) => c,
        // 其余账号也都不宽裕：如实记下最高值，本轮不切
        Some(c) => {
            rep.target_id = Some(c.id);
            rep.target = Some(c.name);
            rep.target_remaining = Some(round1(c.remaining));
            return Ok(Some(rep.with_status("low_no_candidate")));
        }
        None => return Ok(Some(rep.with_status("low_no_candidate"))),
    };
    rep.target_id = Some(target.id.clone());
    rep.target = Some(target.name.clone());
    rep.target_remaining = Some(round1(target.remaining));

    // ZCode 没在跑：直接换登录态，不主动拉起 ZCode
    let (force, restart) = if !store::zcode_running() {
        (false, false)
    } else if settings.hot_switch() {
        (false, false)
    } else if settings.auto_switch_force() {
        (true, settings.launch_after_switch())
    } else {
        // 运行中且既没开热切换也没授权强切：等 ZCode 退出后的下一轮再切
        return Ok(Some(rep.with_status("low_waiting")));
    };

    let switched = {
        let _guard = crate::store_guard();
        // 查额度期间用户可能已经手动切过号：锁内复核，账号变了本轮就作废
        let still_current = match store::read_live(&paths) {
            Ok(Some(v)) => {
                let h = store::canonical_hash(&v);
                store::is_logged_in(&v)
                    && store::find_same_login(&v, &h, &accounts, &paths.home) == active_idx
            }
            Ok(None) => false,
            Err(e) => return Ok(Some(rep.with_error("failed", &e))),
        };
        if !still_current {
            return Ok(Some(rep.with_status("stale")));
        }
        store::switch_to(&paths, &target.id, force, restart, settings.hot_switch())
    };

    match switched {
        Ok(r) => {
            if r.already_active {
                return Ok(Some(rep.with_status("already_active")));
            }
            let mode = if r.hot { "hot" } else if r.killed { "restart" } else { "cold" };
            rep.mode = Some(mode.to_string());
            rep.killed = r.killed;
            rep.launched = r.launched;
            rep.preserved_as = r.preserved_as;
            rep.at = now_str();
            // 当前账号变了，候选额度缓存整体作废
            lock(cache()).clear();
            Ok(Some(rep.with_status("switched")))
        }
        Err(e) => Ok(Some(rep.with_error("failed", &e))),
    }
}

/// 最近一次检测的结果（仅存于内存）
pub fn last_report() -> Option<Value> {
    lock(&LAST).as_ref().and_then(|r| serde_json::to_value(r).ok())
}

/// 设置变更后让后台线程尽快再检测一次（线程正忙时忽略：本轮已经在跑，下一轮自然会读到新设置）
pub fn poke() {
    if RUNNING.load(Ordering::Relaxed) {
        return;
    }
    NEXT_AT_MS.store(unix_ms(), Ordering::Relaxed);
}

fn publish(app: &AppHandle, rep: &Report) {
    *lock(&LAST) = Some(rep.clone());
    let payload = serde_json::to_value(rep).unwrap_or(Value::Null);
    let _ = app.emit("auto-switch://result", &payload);
    if rep.status == "switched" {
        crate::rebuild_tray(app);
        let _ = app.emit("state-changed", ());
    }
}

fn run_loop(app: AppHandle) {
    loop {
        if unix_ms() >= NEXT_AT_MS.load(Ordering::Relaxed) {
            RUNNING.store(true, Ordering::Relaxed);
            let settings = store::load_settings(&Paths::detect());
            // 先排好下一轮再干活，避免检测耗时超过间隔时连续补跑
            NEXT_AT_MS.store(unix_ms() + settings.auto_switch_interval().as_millis() as i64, Ordering::Relaxed);
            if settings.auto_switch() {
                match std::panic::catch_unwind(|| check_once()) {
                    Ok(Ok(Some(rep))) => publish(&app, &rep),
                    Ok(Err(e)) => eprintln!("[auto-switch] 检测失败：{e}"),
                    Ok(Ok(None)) => {}
                    Err(_) => eprintln!("[auto-switch] 检测线程 panic"),
                }
            }
            RUNNING.store(false, Ordering::Relaxed);
        }
        std::thread::sleep(TICK);
    }
}

/// 启动后台检测线程（仅 GUI 模式调用）
pub fn spawn(app: AppHandle) {
    NEXT_AT_MS.store(unix_ms() + FIRST_DELAY.as_millis() as i64, Ordering::Relaxed);
    let _ = std::thread::Builder::new().name("auto-switch".into()).spawn(move || run_loop(app));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(percent_used: Option<f64>, total: Option<f64>, remaining: Option<f64>) -> QuotaItem {
        QuotaItem { percent_used, total, remaining, ..Default::default() }
    }

    #[test]
    fn remaining_is_the_tightest_window() {
        let ov = QuotaOverview {
            items: vec![item(Some(40.0), None, None), item(Some(91.5), None, None), item(None, None, None)],
            percent_used: Some(40.0),
            ..Default::default()
        };
        let r = min_remaining_pct(&ov).unwrap();
        assert!((r - 8.5).abs() < 1e-9, "got {r}");
    }

    #[test]
    fn remaining_falls_back_to_ratio_then_overview() {
        let by_ratio = QuotaOverview { items: vec![item(None, Some(200.0), Some(30.0))], ..Default::default() };
        assert!((min_remaining_pct(&by_ratio).unwrap() - 15.0).abs() < 1e-9);
        let by_overview = QuotaOverview { percent_used: Some(97.0), ..Default::default() };
        assert!((min_remaining_pct(&by_overview).unwrap() - 3.0).abs() < 1e-9);
    }

    #[test]
    fn unknown_or_non_finite_quota_is_not_treated_as_low() {
        assert_eq!(min_remaining_pct(&QuotaOverview::default()), None);
        let nan = QuotaOverview { items: vec![item(Some(f64::NAN), None, None)], ..Default::default() };
        assert_eq!(min_remaining_pct(&nan), None);
    }

    #[test]
    fn target_needs_both_the_threshold_and_a_margin() {
        assert_eq!(required_remaining(10.0, 9.5), 19.5);
        assert_eq!(required_remaining(10.0, 0.5), 10.5);
        assert_eq!(required_remaining(30.0, 5.0), 30.0);
    }
}
