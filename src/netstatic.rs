//! Per-interface traffic history for --month-rotate, ported from the Go
//! agent's netstatic package. Samples every 2 s, merges them into one record
//! per interface every 10 min, keeps 31 days, and uses the same
//! ./net_static.json format so the history carries over between agents.

use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_PRESERVE_DAYS: f64 = 31.0;
const DEFAULT_DETECT: f64 = 2.0;
const DEFAULT_SAVE: f64 = 600.0;
const SAVE_FILE: &str = "./net_static.json";
const REBOUND_ACTIVE_SAMPLES: u32 = 30;

#[derive(Clone, Copy, Default, Debug, PartialEq)]
struct Traffic {
    timestamp: u64,
    tx: u64,
    rx: u64,
}

#[derive(Clone, Debug)]
struct Config {
    preserve_days: f64,
    detect: f64,
    save: f64,
    nics: Option<Vec<String>>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            preserve_days: DEFAULT_PRESERVE_DAYS,
            detect: DEFAULT_DETECT,
            save: DEFAULT_SAVE,
            nics: None,
        }
    }
}

impl Config {
    fn or_default(mut self) -> Self {
        if !(self.preserve_days > 0.0) {
            self.preserve_days = DEFAULT_PRESERVE_DAYS;
        }
        if !(self.detect > 1e-9) {
            self.detect = DEFAULT_DETECT;
        }
        if !(self.save > 1e-9) {
            self.save = DEFAULT_SAVE;
        }
        self
    }

    fn allows(&self, name: &str) -> bool {
        match &self.nics {
            Some(list) if !list.is_empty() => list.iter().any(|n| n == name),
            _ => true,
        }
    }
}

#[derive(Default, Clone, Copy)]
struct Counter {
    value: u64,
    rebound: u64,
    rebound_samples: u32,
}

impl Counter {
    /// Delta since the last sample, guarding against counters that drop to
    /// zero and later come back to their old value.
    fn advance(&mut self, current: u64) -> u64 {
        if current < self.value {
            if self.value > self.rebound {
                self.rebound = self.value;
            }
            self.rebound_samples = 0;
            self.value = current;
            return 0;
        }
        if self.rebound > 0 {
            if current >= self.rebound {
                let rebound = self.rebound;
                self.rebound = 0;
                self.rebound_samples = 0;
                self.value = current;
                return current - rebound;
            }
            let delta = current - self.value;
            self.value = current;
            if delta > 0 {
                self.rebound_samples += 1;
                if self.rebound_samples >= REBOUND_ACTIVE_SAMPLES {
                    self.rebound = 0;
                    self.rebound_samples = 0;
                }
            }
            return delta;
        }
        let delta = current - self.value;
        self.value = current;
        delta
    }
}

#[derive(Default)]
struct State {
    running: bool,
    config: Config,
    store: HashMap<String, Vec<Traffic>>,
    cache: HashMap<String, Vec<Traffic>>,
    last: HashMap<String, (Counter, Counter)>,
    save_failed: bool,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    f(guard.get_or_insert_with(State::default))
}

fn traffic_json(t: &Traffic) -> Value {
    json!({"timestamp": t.timestamp, "tx": t.tx, "rx": t.rx})
}

fn config_json(c: &Config) -> Value {
    json!({
        "data_preserve_day": c.preserve_days,
        "detect_interval": c.detect,
        "save_interval": c.save,
        "nics": c.nics,
    })
}

fn parse_file(data: &[u8]) -> Option<(HashMap<String, Vec<Traffic>>, Config)> {
    let v: Value = serde_json::from_slice(data).ok()?;
    let obj = v.as_object()?;
    let mut store = HashMap::new();
    if let Some(ifaces) = obj.get("interfaces").and_then(Value::as_object) {
        for (name, list) in ifaces {
            let records = list
                .as_array()?
                .iter()
                .map(|r| {
                    Some(Traffic {
                        timestamp: r.get("timestamp")?.as_u64()?,
                        tx: r.get("tx")?.as_u64()?,
                        rx: r.get("rx")?.as_u64()?,
                    })
                })
                .collect::<Option<Vec<_>>>()?;
            store.insert(name.clone(), records);
        }
    }
    let c = obj.get("config").cloned().unwrap_or(Value::Null);
    let config = Config {
        preserve_days: c["data_preserve_day"].as_f64().unwrap_or(0.0),
        detect: c["detect_interval"].as_f64().unwrap_or(0.0),
        save: c["save_interval"].as_f64().unwrap_or(0.0),
        nics: c["nics"].as_array().map(|a| {
            a.iter()
                .filter_map(|n| n.as_str().map(str::to_string))
                .collect()
        }),
    };
    Some((store, config.or_default()))
}

fn purge(state: &mut State) {
    let ttl = (state.config.preserve_days * 86_400.0) as u64;
    let cutoff = now_unix().saturating_sub(ttl);
    state.store.retain(|_, list| {
        list.retain(|t| t.timestamp >= cutoff);
        !list.is_empty()
    });
}

fn load(state: &mut State) {
    match std::fs::read(SAVE_FILE) {
        Ok(data) if !data.is_empty() => match parse_file(&data) {
            Some((store, config)) => {
                state.store = store;
                state.config = config;
                purge(state);
            }
            None => {
                // A corrupt file must not block monitoring; keep it as .bak.
                let _ = std::fs::rename(SAVE_FILE, format!("{SAVE_FILE}.bak"));
                state.config = Config::default();
            }
        },
        _ => state.config = state.config.clone().or_default(),
    }
}

fn save(state: &mut State) -> std::io::Result<()> {
    let mut ifaces = Map::new();
    for (name, list) in &state.store {
        ifaces.insert(
            name.clone(),
            Value::Array(list.iter().map(traffic_json).collect()),
        );
    }
    let doc = json!({"interfaces": ifaces, "config": config_json(&state.config)});
    let tmp = format!("{SAVE_FILE}.tmp");
    std::fs::write(&tmp, serde_json::to_vec(&doc).unwrap_or_default())?;
    std::fs::rename(&tmp, SAVE_FILE)
}

fn report_save(state: &mut State, result: std::io::Result<()>) {
    match result {
        Ok(()) => state.save_failed = false,
        Err(e) if !state.save_failed => {
            state.save_failed = true;
            log!("WARNING: failed to save traffic statistics: {e}");
        }
        Err(_) => {}
    }
}

fn check_writable() -> std::io::Result<()> {
    let probe = format!("{SAVE_FILE}.probe");
    std::fs::write(&probe, b"")?;
    std::fs::remove_file(probe)
}

fn record(state: &mut State, counters: &[(String, u64, u64)], ts: u64) {
    for (name, rx, tx) in counters {
        if !state.config.allows(name) {
            continue;
        }
        let Some((ctx, crx)) = state.last.get_mut(name) else {
            // The first sample only sets the baseline.
            state.last.insert(
                name.clone(),
                (
                    Counter {
                        value: *tx,
                        ..Default::default()
                    },
                    Counter {
                        value: *rx,
                        ..Default::default()
                    },
                ),
            );
            continue;
        };
        let (dtx, drx) = (ctx.advance(*tx), crx.advance(*rx));
        if dtx > 0 || drx > 0 {
            state.cache.entry(name.clone()).or_default().push(Traffic {
                timestamp: ts,
                tx: dtx,
                rx: drx,
            });
        }
    }
}

fn flush(state: &mut State, ts: u64) {
    for (name, list) in std::mem::take(&mut state.cache) {
        let (tx, rx) = list
            .iter()
            .fold((0u64, 0u64), |a, t| (a.0 + t.tx, a.1 + t.rx));
        if tx > 0 || rx > 0 {
            state.store.entry(name).or_default().push(Traffic {
                timestamp: ts,
                tx,
                rx,
            });
        }
    }
}

/// Starts collection (once); later calls are no-ops.
pub fn start_or_continue() {
    let (detect, save_every) = {
        let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
        let state = guard.get_or_insert_with(State::default);
        if state.running {
            return;
        }
        load(state);
        if let Err(e) = check_writable() {
            log!(
                "WARNING: traffic statistics cannot be saved to {SAVE_FILE:?}: {e}. Monthly traffic will be lost when the agent restarts; run the agent from a writable working directory."
            );
        }
        state.running = true;
        (
            Duration::from_secs_f64(state.config.detect),
            Duration::from_secs_f64(state.config.save),
        )
    };
    crate::spawn("netstatic", move || {
        let mut next_save = Instant::now() + save_every;
        loop {
            std::thread::sleep(detect);
            if let Ok(counters) = crate::metrics::net_counters() {
                with_state(|s| record(s, &counters, now_unix()));
            }
            if Instant::now() >= next_save {
                next_save += save_every;
                with_state(|s| {
                    flush(s, now_unix());
                    purge(s);
                    let result = save(s);
                    report_save(s, result);
                });
            }
        }
    });
}

/// Final flush and save (shutdown and restart paths).
pub fn stop() {
    with_state(|s| {
        if !s.running {
            return;
        }
        flush(s, now_unix());
        purge(s);
        let result = save(s);
        report_save(s, result);
    });
}

/// Per-interface (tx, rx) totals with timestamps in [start, end].
pub fn totals_between(start: u64, end: u64) -> HashMap<String, (u64, u64)> {
    with_state(|s| {
        let in_range = |ts: u64| (start == 0 || ts >= start) && (end == 0 || ts <= end);
        let mut res: HashMap<String, (u64, u64)> = HashMap::new();
        for source in [&s.store, &s.cache] {
            for (name, list) in source {
                let (tx, rx) = list
                    .iter()
                    .filter(|t| in_range(t.timestamp))
                    .fold((0u64, 0u64), |a, t| (a.0 + t.tx, a.1 + t.rx));
                if tx > 0 || rx > 0 {
                    let e = res.entry(name.clone()).or_default();
                    e.0 += tx;
                    e.1 += rx;
                }
            }
        }
        res
    })
}

// ---------------------------------------------------------------- reset date

fn local_midnight(year: i64, month: u32, day: u32) -> i64 {
    // Normalise month overflow like Go's time.Date.
    let (y, m) = (
        year + (month as i64 - 1).div_euclid(12),
        (month as i64 - 1).rem_euclid(12) as i32,
    );
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    tm.tm_year = (y - 1900) as i32;
    tm.tm_mon = m;
    tm.tm_mday = day as i32;
    tm.tm_isdst = -1;
    unsafe { libc::mktime(&mut tm) as i64 }
}

fn days_in_month(year: i64, month: u32) -> u32 {
    let (ny, nm) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    (crate::timefmt::days_from_civil(ny, nm, 1) - crate::timefmt::days_from_civil(year, month, 1))
        as u32
}

/// The reset date in a month; days past the month's end roll over to the 1st
/// of the next month.
fn actual_reset(year: i64, month: u32, reset_day: u32) -> i64 {
    if reset_day <= days_in_month(year, month) {
        local_midnight(year, month, reset_day)
    } else {
        local_midnight(year, month + 1, 1)
    }
}

/// Go's utils.GetLastResetDate in the local time zone, as a Unix timestamp.
pub fn last_reset(reset_day: i64, now: i64) -> i64 {
    if !(1..=31).contains(&reset_day) {
        return now;
    }
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let t = now as _;
    unsafe { libc::localtime_r(&t, &mut tm) };
    let (year, month) = (tm.tm_year as i64 + 1900, tm.tm_mon as u32 + 1);
    let this = actual_reset(year, month, reset_day as u32);
    if now >= this {
        return this;
    }
    let (py, pm) = if month == 1 {
        (year - 1, 12)
    } else {
        (year, month - 1)
    };
    actual_reset(py, pm, reset_day as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_rebound() {
        let mut c = Counter {
            value: 100,
            ..Default::default()
        };
        assert_eq!(c.advance(150), 50);
        assert_eq!(c.advance(0), 0); // reset
        assert_eq!(c.advance(10), 10);
        assert_eq!(c.advance(170), 20); // back above the old high-water mark
    }

    #[test]
    fn record_and_flush() {
        let mut s = State::default();
        record(&mut s, &[("eth0".into(), 1000, 500)], 1);
        record(&mut s, &[("eth0".into(), 1600, 700)], 3);
        record(&mut s, &[("eth0".into(), 1700, 800)], 5);
        assert_eq!(s.cache["eth0"].len(), 2);
        flush(&mut s, 10);
        assert_eq!(
            s.store["eth0"],
            vec![Traffic {
                timestamp: 10,
                tx: 300,
                rx: 700
            }]
        );
        let (store, cfg) = parse_file(
            br#"{"interfaces":{"a":[{"timestamp":5,"tx":1,"rx":2}]},"config":{"nics":null}}"#,
        )
        .unwrap();
        assert_eq!(store["a"][0].rx, 2);
        assert_eq!(cfg.detect, DEFAULT_DETECT);
    }

    #[test]
    fn reset_dates() {
        assert_eq!(days_in_month(2026, 2), 28);
        assert_eq!(days_in_month(2024, 2), 29);
        let now = local_midnight(2026, 12, 21) + 3600;
        assert_eq!(last_reset(1, now), local_midnight(2026, 12, 1));
        assert_eq!(last_reset(25, now), local_midnight(2026, 11, 25));
        // Feb has no 31st: the reset rolls to March 1st.
        let march = local_midnight(2026, 3, 2);
        assert_eq!(last_reset(31, march), local_midnight(2026, 3, 1));
        assert_eq!(last_reset(0, now), now);
    }
}
