//! Progress reporting: status line, line-by-line, or full TUI.

use crate::mem::format_bytes;
use std::io::{self, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// TUI: when true, CPU panel shows per-core bars (toggled with `c` / `p`).
static CPU_PER_CORE: AtomicBool = AtomicBool::new(false);
/// Set false on Progress drop so the TUI driver thread exits.
static TUI_ALIVE: AtomicBool = AtomicBool::new(false);
/// Fixed TUI repaint cadence (key toggles still repaint immediately).
const TUI_REFRESH: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressMode {
    Off,
    /// In-place `\r` status line (TTY default).
    Status,
    /// One newline per update.
    Line,
    /// Ratatui dashboard.
    Tui,
}

impl ProgressMode {
    pub fn resolve(progress_lines: bool, tui: bool, quiet: bool) -> Self {
        if quiet {
            return Self::Off;
        }
        if tui {
            return Self::Tui;
        }
        if progress_lines {
            return Self::Line;
        }
        if std::io::stderr().is_terminal() {
            Self::Status
        } else {
            Self::Line
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PhaseState {
    Pending,
    Active,
    Done,
}

#[derive(Clone)]
struct PhaseRow {
    name: &'static str,
    state: PhaseState,
    detail: String,
    elapsed: Duration,
}

pub struct Progress {
    mode: ProgressMode,
    phases: Vec<PhaseRow>,
    active: Option<usize>,
    phase_started: Instant,
    last_emit: Instant,
    interval: Duration,
    dirty: bool,
    started: Instant,
    tui: Option<TuiState>,
    /// Secondary status under the main tick (e.g. spill write in progress).
    activities: Vec<(String, String)>,
}

struct TuiState {
    inner: Arc<Mutex<TuiInner>>,
}

struct TuiInner {
    terminal: ratatui::DefaultTerminal,
    cpu: CpuMonitor,
    /// Latest phase/activity snapshot from the signer thread.
    paint: TuiPaint,
}

#[derive(Clone)]
struct TuiPaint {
    phases: Vec<PhaseRow>,
    activities: Vec<String>,
    started: Instant,
    phase_started: Instant,
}

/// (Idle, total) ticks for the system and for each core.
type CpuTicks = (u64, u64);
type CpuSample = (CpuTicks, Vec<CpuTicks>);

/// System-wide and per-core CPU utilization from host tick deltas
/// (Linux `/proc/stat`, Darwin `host_processor_info`).
/// None means no measurement, distinct from a measured idle CPU.
#[derive(Default)]
struct CpuMonitor {
    prev: Option<CpuSample>,
    util_pct: Option<f64>,
    core_util: Vec<Option<f64>>,
}

impl CpuMonitor {
    fn new() -> Self {
        Self {
            prev: read_cpu_sample(),
            ..Self::default()
        }
    }

    fn sample(&mut self) {
        self.update(read_cpu_sample());
    }

    fn update(&mut self, sample: Option<CpuSample>) {
        let Some((system, cores)) = sample else {
            *self = Self::default();
            return;
        };
        if let Some((prev_system, prev_cores)) = &self.prev {
            update_utilization(&mut self.util_pct, *prev_system, system);
            self.core_util.resize(cores.len(), None);
            for ((pct, &prev), &now) in self.core_util.iter_mut().zip(prev_cores).zip(&cores) {
                update_utilization(pct, prev, now);
            }
        }
        self.prev = Some((system, cores));
    }
}

fn update_utilization(pct: &mut Option<f64>, prev: CpuTicks, now: CpuTicks) {
    let di = now.0.saturating_sub(prev.0);
    let dt = now.1.saturating_sub(prev.1);
    if dt > 0 {
        *pct = Some((100.0 * (1.0 - di as f64 / dt as f64)).clamp(0.0, 100.0));
    }
}

fn parse_cpu_times(line: &str) -> Option<CpuTicks> {
    let mut parts = line.split_whitespace().skip(1);
    let mut vals = [0u64; 8];
    for v in vals.iter_mut() {
        *v = parts.next()?.parse().ok()?;
    }
    let idle = vals[3].saturating_add(vals[4]); // idle + iowait
    let total: u64 = vals.iter().sum();
    Some((idle, total))
}

/// Aggregate `(idle, total)` plus per-core samples.
fn read_cpu_sample() -> Option<CpuSample> {
    #[cfg(target_os = "linux")]
    {
        read_proc_stat_cpus()
    }
    #[cfg(target_os = "macos")]
    {
        read_host_processor_cpus()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

/// Linux: aggregate `(idle, total)` plus per-`cpuN` samples from `/proc/stat`.
#[cfg(target_os = "linux")]
fn read_proc_stat_cpus() -> Option<CpuSample> {
    let s = std::fs::read_to_string("/proc/stat").ok()?;
    let mut agg = None;
    let mut per = Vec::new();
    for line in s.lines() {
        if line.starts_with("cpu ") {
            agg = parse_cpu_times(line);
        } else if let Some(rest) = line.strip_prefix("cpu") {
            if rest.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                if let Some(t) = parse_cpu_times(line) {
                    per.push(t);
                }
            }
        } else if agg.is_some() {
            break;
        }
    }
    Some((agg?, per))
}

/// Darwin: per-core user/system/idle/nice ticks via `host_processor_info`.
#[cfg(target_os = "macos")]
fn read_host_processor_cpus() -> Option<CpuSample> {
    let mut cpu_count: libc::natural_t = 0;
    let mut info: libc::processor_info_array_t = std::ptr::null_mut();
    let mut info_count: libc::mach_msg_type_number_t = 0;
    // SAFETY: host_processor_info writes count/info on KERN_SUCCESS; the
    // returned array is vm_deallocate'd below. mach_host_self is the usual
    // host port for this query (libc marks it deprecated in favour of mach2).
    #[allow(deprecated)]
    let rc = unsafe {
        libc::host_processor_info(
            libc::mach_host_self(),
            libc::PROCESSOR_CPU_LOAD_INFO,
            &mut cpu_count,
            &mut info,
            &mut info_count,
        )
    };
    if rc != libc::KERN_SUCCESS || info.is_null() || cpu_count == 0 {
        return None;
    }

    let n = info_count as usize;
    let states = libc::CPU_STATE_MAX as usize;
    let expected = (cpu_count as usize).saturating_mul(states);
    // SAFETY: info points at info_count CPU-load words from host_processor_info
    // (four natural_t ticks per core: user/system/idle/nice).
    let ticks = unsafe { std::slice::from_raw_parts(info.cast::<u32>(), n) };
    let sample = if n >= expected {
        let mut per = Vec::with_capacity(cpu_count as usize);
        let mut agg_idle = 0u64;
        let mut agg_total = 0u64;
        for core in 0..cpu_count as usize {
            let base = core * states;
            let user = u64::from(ticks[base + libc::CPU_STATE_USER as usize]);
            let system = u64::from(ticks[base + libc::CPU_STATE_SYSTEM as usize]);
            let idle = u64::from(ticks[base + libc::CPU_STATE_IDLE as usize]);
            let nice = u64::from(ticks[base + libc::CPU_STATE_NICE as usize]);
            let total = user + system + idle + nice;
            per.push((idle, total));
            agg_idle = agg_idle.saturating_add(idle);
            agg_total = agg_total.saturating_add(total);
        }
        Some(((agg_idle, agg_total), per))
    } else {
        None
    };

    // SAFETY: deallocate the buffer host_processor_info allocated for us.
    // mach_task_self is deprecated in libc in favour of mach2; same pattern
    // as other Darwin helpers in this crate.
    #[allow(deprecated)]
    unsafe {
        let _ = libc::vm_deallocate(
            libc::mach_task_self(),
            info as libc::vm_address_t,
            n * size_of::<u32>(),
        );
    }
    sample
}

fn util_color(pct: f64) -> ratatui::style::Color {
    use ratatui::style::Color;
    if pct < 50.0 {
        Color::Green
    } else if pct < 80.0 {
        Color::Yellow
    } else if pct <= 90.0 {
        Color::LightRed
    } else {
        Color::Red
    }
}

impl Progress {
    /// `phase_names` is the ordered list of stages this run will go through
    /// (it depends on denial mode / ZONEMD), shown as pending until reached.
    pub fn new(mode: ProgressMode, phase_names: &[&'static str]) -> Self {
        let interval = match mode {
            ProgressMode::Status => Duration::from_millis(250),
            ProgressMode::Line => Duration::from_millis(1000),
            ProgressMode::Tui => TUI_REFRESH,
            ProgressMode::Off => Duration::from_secs(3600),
        };
        let phases: Vec<PhaseRow> = phase_names
            .iter()
            .map(|&name| PhaseRow {
                name,
                state: PhaseState::Pending,
                detail: String::new(),
                elapsed: Duration::ZERO,
            })
            .collect();

        let tui = if mode == ProgressMode::Tui {
            match ratatui::try_init() {
                Ok(terminal) => {
                    // Raw mode disables ISIG, so Ctrl+C is not delivered as
                    // SIGINT. A driver thread owns keys + periodic redraw.
                    CPU_PER_CORE.store(false, Ordering::Relaxed);
                    TUI_ALIVE.store(true, Ordering::Relaxed);
                    let now = Instant::now();
                    let inner = Arc::new(Mutex::new(TuiInner {
                        terminal,
                        cpu: CpuMonitor::new(),
                        paint: TuiPaint {
                            phases: phases.clone(),
                            activities: Vec::new(),
                            started: now,
                            phase_started: now,
                        },
                    }));
                    start_tui_driver(Arc::clone(&inner));
                    Some(TuiState { inner })
                }
                Err(e) => {
                    let _ = writeln!(
                        io::stderr(),
                        "warning: TUI init failed ({e}); falling back to --progress-lines"
                    );
                    None
                }
            }
        } else {
            None
        };

        let mode = if mode == ProgressMode::Tui && tui.is_none() {
            ProgressMode::Line
        } else {
            mode
        };

        Self {
            mode,
            phases,
            active: None,
            phase_started: Instant::now(),
            last_emit: Instant::now() - Duration::from_secs(10),
            interval,
            dirty: false,
            started: Instant::now(),
            tui,
            activities: Vec::new(),
        }
    }

    /// Set (or update) a secondary activity line identified by `key`
    /// (force-emitted; bypasses tick throttle). Several keys may be active at
    /// once, e.g. one spill per parse shard.
    ///
    /// Use for blocking work that would otherwise look like a hung phase
    /// (e.g. writing a sort spill fragment to disk).
    pub fn activity(&mut self, key: &str, msg: &str) {
        if self.mode == ProgressMode::Off {
            return;
        }
        match self.activities.iter_mut().find(|(k, _)| k == key) {
            Some((_, m)) => *m = msg.to_string(),
            None => self.activities.push((key.to_string(), msg.to_string())),
        }
        self.emit_activity_now(msg);
    }

    /// Clear the activity line for `key` after its blocking work finishes.
    pub fn clear_activity(&mut self, key: &str) {
        if self.mode == ProgressMode::Off {
            return;
        }
        let Some(pos) = self.activities.iter().position(|(k, _)| k == key) else {
            return;
        };
        self.activities.remove(pos);
        match self.mode {
            ProgressMode::Line => {
                let _ = writeln!(io::stderr(), "{} {key} done", self.phase_tag());
            }
            ProgressMode::Status => {
                // Next tick redraws without the activity suffix.
                self.last_emit = Instant::now() - self.interval;
            }
            ProgressMode::Tui => self.draw_tui(),
            ProgressMode::Off => {}
        }
    }

    fn emit_activity_now(&mut self, msg: &str) {
        self.last_emit = Instant::now();
        let tag = self.phase_tag();
        match self.mode {
            ProgressMode::Line => {
                let _ = writeln!(io::stderr(), "{tag} {msg}");
            }
            ProgressMode::Status => {
                self.emit_status(&format!("{tag} {msg}"));
            }
            ProgressMode::Tui => self.draw_tui(),
            ProgressMode::Off => {}
        }
    }

    pub fn phase(&mut self, name: &str) {
        if self.mode == ProgressMode::Off {
            return;
        }
        // Complete previous
        if let Some(i) = self.active {
            self.phases[i].state = PhaseState::Done;
            self.phases[i].elapsed = self.phase_started.elapsed();
        }
        self.finish_line();
        let idx = self.phases.iter().position(|p| p.name == name).unwrap_or(0);
        self.phases[idx].state = PhaseState::Active;
        self.phases[idx].detail.clear();
        self.activities.clear();
        self.active = Some(idx);
        self.phase_started = Instant::now();
        self.last_emit = Instant::now() - self.interval;

        match self.mode {
            ProgressMode::Line | ProgressMode::Status => {
                let _ = writeln!(io::stderr(), "{} starting...", self.phase_tag());
            }
            ProgressMode::Tui => self.draw_tui(),
            ProgressMode::Off => {}
        }
    }

    /// `[N/M name]` with 1-based phase index and total phase count.
    fn phase_tag(&self) -> String {
        let total = self.phases.len();
        match self.active {
            Some(i) => format!("[{}/{} {}]", i + 1, total, self.phases[i].name),
            None => "[?]".into(),
        }
    }

    pub fn tick_bytes(&mut self, done: u64, total: u64, extra: &str) {
        let pct = pct(done, total);
        let msg = format!(
            "{:>5.1}%  {} / {}  {}  {}",
            pct,
            format_bytes(done as usize),
            format_bytes(total as usize),
            self.byte_rate(done),
            extra
        );
        self.tick_msg(&msg, done, total);
    }

    pub fn tick_frac(&mut self, done: u64, total: u64, unit: &str, extra: &str) {
        // Hot-path callers tick per owner: skip all formatting unless the
        // rate limiter will let this tick through.
        if self.mode == ProgressMode::Off || self.last_emit.elapsed() < self.interval {
            return;
        }
        let pct = pct(done, total);
        let elapsed = self.phase_started.elapsed().as_secs_f64().max(0.001);
        let rate = done as f64 / elapsed;
        let eta = if rate > 0.0 && total > done {
            format!("  ETA {}", format_duration((total - done) as f64 / rate))
        } else {
            String::new()
        };
        let total_s = if total > 0 {
            format_count(total)
        } else {
            "?".into()
        };
        let msg = format!(
            "{:>5.1}%  {} / {} {}  ({:.0}/s){}  {}",
            pct,
            format_count(done),
            total_s,
            unit,
            rate,
            eta,
            extra
        );
        self.tick_msg(&msg, done, total);
    }

    pub fn done_phase(&mut self, summary: &str) {
        if self.mode == ProgressMode::Off {
            return;
        }
        if let Some(i) = self.active {
            self.phases[i].state = PhaseState::Done;
            self.phases[i].elapsed = self.phase_started.elapsed();
            self.phases[i].detail = summary.to_string();
        }
        self.finish_line();
        let secs = self.phase_started.elapsed().as_secs_f64();
        match self.mode {
            ProgressMode::Line | ProgressMode::Status => {
                let _ = writeln!(
                    io::stderr(),
                    "{} done in {secs:.1}s — {summary}",
                    self.phase_tag()
                );
            }
            ProgressMode::Tui => self.draw_tui(),
            ProgressMode::Off => {}
        }
    }

    fn tick_msg(&mut self, msg: &str, done: u64, total: u64) {
        if self.mode == ProgressMode::Off || !self.should_emit() {
            return;
        }
        if let Some(i) = self.active {
            self.phases[i].detail = msg.to_string();
            let _ = (done, total);
        }
        let tag = self.phase_tag();
        let full = match self.activities.as_slice() {
            [] => format!("{tag} {msg}"),
            [(_, a)] => format!("{tag} {msg}  · {a}"),
            many => format!("{tag} {msg}  · {} spills in background", many.len()),
        };
        match self.mode {
            ProgressMode::Status => self.emit_status(&full),
            ProgressMode::Line => {
                let _ = writeln!(io::stderr(), "{full}");
            }
            ProgressMode::Tui => self.draw_tui(),
            ProgressMode::Off => {}
        }
    }

    fn should_emit(&mut self) -> bool {
        if self.last_emit.elapsed() >= self.interval {
            self.last_emit = Instant::now();
            true
        } else {
            false
        }
    }

    fn byte_rate(&self, done: u64) -> String {
        let elapsed = self.phase_started.elapsed().as_secs_f64().max(0.001);
        format!("{}/s", format_bytes((done as f64 / elapsed) as usize))
    }

    fn emit_status(&mut self, msg: &str) {
        let mut err = io::stderr().lock();
        let _ = write!(err, "\r{:<120}\r{msg}", "");
        let _ = err.flush();
        self.dirty = true;
    }

    fn finish_line(&mut self) {
        if self.dirty {
            let _ = writeln!(io::stderr());
            self.dirty = false;
        }
    }

    fn draw_tui(&mut self) {
        let Some(tui) = &self.tui else {
            return;
        };
        let Ok(mut inner) = tui.inner.lock() else {
            return;
        };
        // The driver thread repaints on a fixed cadence; only publish state here.
        inner.paint.phases = self.phases.clone();
        inner.paint.activities = self.activities.iter().map(|(_, m)| m.clone()).collect();
        inner.paint.started = self.started;
        inner.paint.phase_started = self.phase_started;
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        self.finish_line();
        TUI_ALIVE.store(false, Ordering::Relaxed);
        if let Some(tui) = self.tui.take() {
            // Wait for the driver to release its Arc before dropping the terminal.
            for _ in 0..40 {
                if Arc::strong_count(&tui.inner) <= 1 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            drop(tui);
            ratatui::restore();
        }
    }
}

fn render_tui(inner: &mut TuiInner) {
    let paint = &inner.paint;
    let cpu_util = inner.cpu.util_pct;
    let core_util = &inner.cpu.core_util;
    let cpu_cores = core_util.len();
    let can_toggle = cpu_util.is_some() && cpu_cores > 0;
    let per_core = can_toggle && CPU_PER_CORE.load(Ordering::Relaxed);
    let cpu_panel_h = if per_core {
        // Each core is "nnn " (4 cols); wrap ~16 per row.
        let rows = cpu_cores.max(1).div_ceil(16);
        (3 + rows as u16).min(16)
    } else {
        3
    };
    let overall = paint.started.elapsed();
    let phase_elapsed = paint.phase_started.elapsed();
    let phases = paint.phases.clone();
    // One line per in-flight spill; always reserve at least one row.
    const MAX_ACTIVITY_ROWS: usize = 8;
    let mut activity_lines: Vec<String> = paint.activities.clone();
    if activity_lines.len() > MAX_ACTIVITY_ROWS {
        let extra = activity_lines.len() - (MAX_ACTIVITY_ROWS - 1);
        activity_lines.truncate(MAX_ACTIVITY_ROWS - 1);
        activity_lines.push(format!("… +{extra} more spills in background"));
    }
    let activity_rows = activity_lines.len().max(1) as u16;
    let current_h = 5 + activity_rows;

    let _ = inner.terminal.draw(|frame| {
        use ratatui::layout::{Constraint, Direction, Layout};
        use ratatui::style::{Color, Modifier, Style};
        use ratatui::text::{Line, Span};
        use ratatui::widgets::{Block, Borders, Gauge, List, ListItem, Paragraph};

        let area = frame.area();
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Length(phases.len() as u16 + 2),
                Constraint::Length(current_h),
                Constraint::Min(2),
                Constraint::Length(cpu_panel_h),
            ])
            .split(area);

        let title = Paragraph::new(Line::from(vec![
            Span::styled(
                " dwg-dnssec-signer ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                "elapsed {}",
                format_duration(overall.as_secs_f64())
            )),
        ]))
        .block(Block::default().borders(Borders::ALL).title("DNSSEC sign"));
        frame.render_widget(title, chunks[0]);

        let items: Vec<ListItem> = phases
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let (mark, style) = match p.state {
                    PhaseState::Pending => ("·", Style::default().fg(Color::DarkGray)),
                    PhaseState::Active => (
                        "▶",
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    ),
                    PhaseState::Done => ("✓", Style::default().fg(Color::Green)),
                };
                let elapsed = if p.state == PhaseState::Done {
                    format!(" ({:.1}s)", p.elapsed.as_secs_f64())
                } else if p.state == PhaseState::Active {
                    format!(" ({:.1}s)", phase_elapsed.as_secs_f64())
                } else {
                    String::new()
                };
                let detail = if p.detail.is_empty() {
                    String::new()
                } else {
                    format!("  — {}", p.detail)
                };
                ListItem::new(Line::from(Span::styled(
                    format!(" {mark} {} {}{elapsed}{detail}", i + 1, p.name),
                    style,
                )))
            })
            .collect();
        let list = List::new(items).block(Block::default().borders(Borders::ALL).title("Phases"));
        frame.render_widget(list, chunks[1]);

        let (ratio, progress_line) = phases
            .iter()
            .find(|p| p.state == PhaseState::Active)
            .map(|p| {
                let ratio = parse_pct_from_detail(&p.detail).unwrap_or(0.0);
                (ratio, p.detail.clone())
            })
            .unwrap_or((0.0, String::new()));
        let activity_text: Vec<Line> = if activity_lines.is_empty() {
            vec![Line::from(Span::raw(" "))]
        } else {
            activity_lines
                .iter()
                .map(|l| Line::from(Span::raw(l.clone())))
                .collect()
        };

        let current_block = Block::default().borders(Borders::ALL).title("Current");
        let current_inner = current_block.inner(chunks[2]);
        frame.render_widget(current_block, chunks[2]);
        let current_rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(activity_rows),
                Constraint::Min(1),
            ])
            .split(current_inner);
        frame.render_widget(
            Paragraph::new(Line::from(Span::raw(progress_line))),
            current_rows[0],
        );
        frame.render_widget(
            Paragraph::new(activity_text).style(if activity_lines.is_empty() {
                Style::default().fg(Color::DarkGray)
            } else {
                Style::default()
                    .fg(Color::Magenta)
                    .add_modifier(Modifier::BOLD)
            }),
            current_rows[1],
        );
        let gauge = Gauge::default()
            .gauge_style(Style::default().fg(Color::Cyan).bg(Color::Black))
            .ratio(ratio.clamp(0.0, 1.0));
        frame.render_widget(gauge, current_rows[2]);

        let help = Paragraph::new(if can_toggle {
            "c/p toggles per-core CPU · Ctrl+C / q / Esc abort · totals after sort where possible"
        } else {
            "Ctrl+C / q / Esc abort · totals after sort where possible"
        })
        .block(Block::default().borders(Borders::ALL).title("Help"));
        frame.render_widget(help, chunks[3]);

        let Some(cpu_util) = cpu_util else {
            let cpu = Paragraph::new("System and per-core CPU utilization unavailable")
                .block(Block::default().borders(Borders::ALL).title("CPU"));
            frame.render_widget(cpu, chunks[4]);
            return;
        };
        if per_core {
            let mut lines: Vec<Line> = Vec::new();
            lines.push(Line::from(vec![
                Span::raw(format!("cores {cpu_cores}  ·  avg ")),
                Span::styled(
                    format!("{cpu_util:5.1}%"),
                    Style::default().fg(util_color(cpu_util)),
                ),
                Span::styled("  ·  c=aggregate", Style::default().fg(Color::DarkGray)),
            ]));
            const PER_ROW: usize = 16;
            for (row_i, chunk) in core_util.chunks(PER_ROW).enumerate() {
                let mut spans: Vec<Span> = Vec::with_capacity(chunk.len() * 2);
                for (j, &pct) in chunk.iter().enumerate() {
                    let core = row_i * PER_ROW + j;
                    if j > 0 {
                        spans.push(Span::raw(" "));
                    }
                    let Some(pct) = pct else {
                        spans.push(Span::raw(format!("{core:>2}:n/a")));
                        continue;
                    };
                    // Fixed "cc:nnn" width so 5 vs 100 does not shift columns.
                    let n = pct.round().clamp(0.0, 100.0) as u32;
                    spans.push(Span::styled(
                        format!("{core:>2}:{n:>3}"),
                        Style::default().fg(util_color(pct)),
                    ));
                }
                lines.push(Line::from(spans));
            }
            let cpu = Paragraph::new(lines).block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("CPU (per-core)"),
            );
            frame.render_widget(cpu, chunks[4]);
        } else {
            let cpu_label = if can_toggle {
                format!("cores {cpu_cores}  ·  utilization {cpu_util:5.1}%  ·  c=per-core")
            } else {
                format!("utilization {cpu_util:5.1}%  ·  per-core unavailable")
            };
            let cpu = Gauge::default()
                .block(Block::default().borders(Borders::ALL).title("CPU"))
                .gauge_style(Style::default().fg(util_color(cpu_util)).bg(Color::Black))
                .ratio((cpu_util / 100.0).clamp(0.0, 1.0))
                .label(cpu_label);
            frame.render_widget(cpu, chunks[4]);
        }
    });
}

/// Keys + periodic redraw while the TUI owns the terminal (raw mode).
fn start_tui_driver(inner: Arc<Mutex<TuiInner>>) {
    let _ = std::thread::Builder::new()
        .name("tui-driver".into())
        .spawn(move || {
            use crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers};
            let mut last_toggle = Instant::now() - Duration::from_secs(1);
            let mut next_render = Instant::now();
            while TUI_ALIVE.load(Ordering::Relaxed) {
                let timeout = next_render.saturating_duration_since(Instant::now());
                match crossterm::event::poll(timeout) {
                    Ok(true) => match crossterm::event::read() {
                        Ok(Event::Key(key)) => {
                            if key.kind == KeyEventKind::Repeat {
                                continue;
                            }
                            let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
                            let quit = matches!(key.code, KeyCode::Char('q') | KeyCode::Esc)
                                || (matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
                                    && ctrl);
                            if quit {
                                TUI_ALIVE.store(false, Ordering::Relaxed);
                                ratatui::restore();
                                let _ = writeln!(io::stderr(), "interrupted");
                                std::process::exit(130);
                            }
                            let toggle = !ctrl
                                && match key.code {
                                    KeyCode::Char(c) => {
                                        matches!(c, 'c' | 'C' | 'p' | 'P')
                                    }
                                    _ => false,
                                };
                            // Debounce Press+Release (and double-delivery) so one
                            // keystroke flips the view once, then redraw immediately.
                            if toggle && last_toggle.elapsed() >= Duration::from_millis(250) {
                                last_toggle = Instant::now();
                                CPU_PER_CORE.fetch_xor(true, Ordering::Relaxed);
                                if let Ok(mut g) = inner.lock() {
                                    g.cpu.sample();
                                    render_tui(&mut g);
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    },
                    Ok(false) => {
                        if !TUI_ALIVE.load(Ordering::Relaxed) {
                            break;
                        }
                        if let Ok(mut g) = inner.lock() {
                            g.cpu.sample();
                            render_tui(&mut g);
                        }
                        next_render = Instant::now() + TUI_REFRESH;
                    }
                    Err(_) => break,
                }
            }
        });
}

fn pct(done: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        (done as f64 * 100.0) / total as f64
    }
}

fn parse_pct_from_detail(detail: &str) -> Option<f64> {
    // Expect leading " 12.3%"
    let s = detail.trim_start();
    let end = s.find('%')?;
    let num: f64 = s[..end].trim().parse().ok()?;
    Some((num / 100.0).clamp(0.0, 1.0))
}

fn format_count(n: u64) -> String {
    if n >= 1_000_000_000 {
        format!("{:.2}B", n as f64 / 1e9)
    } else if n >= 1_000_000 {
        format!("{:.2}M", n as f64 / 1e6)
    } else if n >= 1_000 {
        format!("{:.2}k", n as f64 / 1e3)
    } else {
        n.to_string()
    }
}

fn format_duration(secs: f64) -> String {
    if secs < 60.0 {
        format!("{secs:.0}s")
    } else if secs < 3600.0 {
        format!("{:.0}m{:.0}s", (secs / 60.0).floor(), secs % 60.0)
    } else {
        format!(
            "{:.0}h{:.0}m",
            (secs / 3600.0).floor(),
            ((secs % 3600.0) / 60.0).floor()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_monitor_distinguishes_missing_from_idle() {
        let mut cpu = CpuMonitor::default();
        cpu.update(Some(((10, 20), vec![(5, 10), (5, 10)])));
        assert_eq!(cpu.util_pct, None);
        cpu.update(Some(((15, 25), vec![(10, 15), (5, 10)])));
        assert_eq!(cpu.util_pct, Some(0.0));
        assert_eq!(cpu.core_util, [Some(0.0), None]);
        cpu.update(None);
        assert_eq!(cpu.util_pct, None);
        assert!(cpu.core_util.is_empty());
        cpu.update(Some(((20, 40), vec![])));
        assert_eq!(cpu.util_pct, None);
        cpu.update(Some(((25, 50), vec![])));
        assert_eq!(cpu.util_pct, Some(50.0));
        assert!(cpu.core_util.is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_reports_system_and_per_core_utilization() {
        let mut cpu = CpuMonitor::new();
        // Baseline was taken in new(); sleep so host ticks advance.
        std::thread::sleep(Duration::from_millis(50));
        cpu.sample();
        assert!(cpu.util_pct.is_some(), "system utilization");
        assert!(!cpu.core_util.is_empty(), "per-core samples");
        assert!(
            cpu.core_util.iter().any(Option::is_some),
            "at least one core utilization"
        );
    }
}
