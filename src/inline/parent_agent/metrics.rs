//! Prometheus metrics for `dwg-dnssec-parent-agent` (`GET /metrics`).
//!
//! One process-wide registry with the `parent_agent_` prefix. Per-child
//! series are labelled `child`; state gauges are one-hot over a fixed label
//! set so a dashboard can show "what is each child doing now".

use super::parental::ChildStatus;
use anyhow::Result;
use prometheus::{
    Encoder, HistogramOpts, HistogramVec, IntCounterVec, IntGauge, IntGaugeVec, Opts, Registry,
    TextEncoder,
};
use std::sync::OnceLock;

/// CDS pass outcomes (`parent_agent_cds_state`).
pub const CDS_STATES: &[&str] = &[
    "in_sync",
    "no_signal",
    "pending",
    "changed",
    "rejected",
    "inconsistent",
    "unreachable_retry",
    "delete_ignored",
    "bootstrap_disabled",
    "bootstrap_rejected",
    "unchanged",
    "error",
    "other",
];

/// CSYNC pass outcomes (`parent_agent_csync_state`).
pub const CSYNC_STATES: &[&str] = &[
    "applied",
    "in_sync",
    "already_processed",
    "no_csync",
    "skipped",
    "error",
    "other",
];

pub struct AgentMetrics {
    pub registry: Registry,
    pub info: IntGaugeVec,
    pub children: IntGauge,
    pub polls: IntCounterVec,
    pub poll_duration: HistogramVec,
    pub last_poll: IntGaugeVec,
    pub last_change: IntGaugeVec,
    pub child_servers: IntGaugeVec,
    pub parent_ds: IntGaugeVec,
    pub cds_state: IntGaugeVec,
    pub csync_state: IntGaugeVec,
    pub updates: IntCounterVec,
    pub confirms: IntCounterVec,
    pub dsync_notify: IntCounterVec,
    pub hook_tasks: IntCounterVec,
}

fn build() -> Result<AgentMetrics> {
    let registry = Registry::new_custom(Some("parent_agent".into()), None)?;
    let info = IntGaugeVec::new(
        Opts::new("info", "Always 1; labels describe this agent"),
        &["mode", "source", "parent_zone", "version"],
    )?;
    let children = IntGauge::new("children", "Managed child zones")?;
    let polls = IntCounterVec::new(
        Opts::new("polls_total", "Child polls by outcome (ok / error)"),
        &["child", "outcome"],
    )?;
    let poll_duration = HistogramVec::new(
        HistogramOpts::new("poll_duration_seconds", "Wall time of one child poll").buckets(vec![
            0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 120.0,
        ]),
        &["child"],
    )?;
    let last_poll = IntGaugeVec::new(
        Opts::new("last_poll_timestamp_seconds", "Unix time of the last poll"),
        &["child"],
    )?;
    let last_change = IntGaugeVec::new(
        Opts::new(
            "last_change_timestamp_seconds",
            "Unix time the agent last changed the parent for this child",
        ),
        &["child"],
    )?;
    let child_servers = IntGaugeVec::new(
        Opts::new("child_servers", "Child nameservers read on the last poll"),
        &["child"],
    )?;
    let parent_ds = IntGaugeVec::new(
        Opts::new(
            "parent_ds_records",
            "DS records at the parent after the last poll",
        ),
        &["child"],
    )?;
    let cds_state = IntGaugeVec::new(
        Opts::new("cds_state", "Current CDS/CDNSKEY outcome (one-hot)"),
        &["child", "state"],
    )?;
    let csync_state = IntGaugeVec::new(
        Opts::new("csync_state", "Current CSYNC outcome (one-hot)"),
        &["child", "state"],
    )?;
    let updates = IntCounterVec::new(
        Opts::new(
            "updates_total",
            "RFC 2136 UPDATEs to the parent (ok / prereq_failed / error)",
        ),
        &["child", "rrtype", "outcome"],
    )?;
    let confirms = IntCounterVec::new(
        Opts::new(
            "confirms_total",
            "Parent DS confirmations across every parent NS (ok / timeout)",
        ),
        &["child", "outcome"],
    )?;
    let dsync_notify = IntCounterVec::new(
        Opts::new(
            "dsync_notify_total",
            "RFC 9859 NOTIFYs received (accepted / refused)",
        ),
        &["kind", "outcome"],
    )?;
    let hook_tasks = IntCounterVec::new(
        Opts::new(
            "hook_tasks_total",
            "Pusher-mode hook tasks (acked / failed)",
        ),
        &["child", "action", "outcome"],
    )?;
    registry.register(Box::new(info.clone()))?;
    registry.register(Box::new(children.clone()))?;
    registry.register(Box::new(polls.clone()))?;
    registry.register(Box::new(poll_duration.clone()))?;
    registry.register(Box::new(last_poll.clone()))?;
    registry.register(Box::new(last_change.clone()))?;
    registry.register(Box::new(child_servers.clone()))?;
    registry.register(Box::new(parent_ds.clone()))?;
    registry.register(Box::new(cds_state.clone()))?;
    registry.register(Box::new(csync_state.clone()))?;
    registry.register(Box::new(updates.clone()))?;
    registry.register(Box::new(confirms.clone()))?;
    registry.register(Box::new(dsync_notify.clone()))?;
    registry.register(Box::new(hook_tasks.clone()))?;
    Ok(AgentMetrics {
        registry,
        info,
        children,
        polls,
        poll_duration,
        last_poll,
        last_change,
        child_servers,
        parent_ds,
        cds_state,
        csync_state,
        updates,
        confirms,
        dsync_notify,
        hook_tasks,
    })
}

pub fn metrics() -> &'static AgentMetrics {
    static M: OnceLock<AgentMetrics> = OnceLock::new();
    M.get_or_init(|| build().expect("parent-agent metrics registry"))
}

/// Map a CDS status line to a [`CDS_STATES`] label.
pub fn cds_state_label(line: &str) -> &'static str {
    let l = line.to_ascii_lowercase();
    if l == "unchanged" {
        "unchanged"
    } else if l.starts_with("error") {
        "error"
    } else if l.starts_with("unreachable_retry") {
        "unreachable_retry"
    } else if l.contains("disagree") {
        "inconsistent"
    } else if l.starts_with("bootstrap rejected") {
        "bootstrap_rejected"
    } else if l.starts_with("rejected") || l.contains("sentinel refused") {
        "rejected"
    } else if l.contains("in sync") {
        "in_sync"
    } else if l.starts_with("no cds") {
        "no_signal"
    } else if l.contains("pending") {
        "pending"
    } else if l.contains("parent ds set")
        || l.contains("parent ds updated")
        || l.contains("parent ds removed")
    {
        "changed"
    } else if l.starts_with("delete signal ignored") || l.contains("sentinel ignored") {
        "delete_ignored"
    } else if l.contains("bootstrap disabled") {
        "bootstrap_disabled"
    } else {
        "other"
    }
}

/// Map a CSYNC status line to a [`CSYNC_STATES`] label.
pub fn csync_state_label(line: &str) -> &'static str {
    let l = line.to_ascii_lowercase();
    if l.starts_with("error") {
        "error"
    } else if l.contains("applied") {
        "applied"
    } else if l.contains("already in sync") {
        "in_sync"
    } else if l.contains("already processed") {
        "already_processed"
    } else if l.starts_with("no csync") {
        "no_csync"
    } else if l.contains("skip") || l.contains("ignored") {
        "skipped"
    } else {
        "other"
    }
}

fn one_hot(g: &IntGaugeVec, child: &str, states: &[&str], current: &str) {
    for s in states {
        g.with_label_values(&[child, s])
            .set(i64::from(*s == current));
    }
}

impl AgentMetrics {
    pub fn set_info(&self, mode: &str, source: &str, parent_zone: &str, children: usize) {
        self.info
            .with_label_values(&[mode, source, parent_zone, crate::cli::VERSION])
            .set(1);
        self.children.set(children as i64);
    }

    /// Record one finished parental poll.
    pub fn record_poll(&self, st: &ChildStatus, secs: f64) {
        let c = st.child.as_str();
        let failed = st.error.is_some()
            || st.cds.as_deref().is_some_and(|s| s.starts_with("error"))
            || st.csync.as_deref().is_some_and(|s| s.starts_with("error"));
        self.polls
            .with_label_values(&[c, if failed { "error" } else { "ok" }])
            .inc();
        self.poll_duration.with_label_values(&[c]).observe(secs);
        self.last_poll
            .with_label_values(&[c])
            .set(st.last_poll_unix);
        if let Some(t) = st.last_change_unix {
            self.last_change.with_label_values(&[c]).set(t);
        }
        if st.error.is_none() {
            self.child_servers
                .with_label_values(&[c])
                .set(st.servers.len() as i64);
            self.parent_ds
                .with_label_values(&[c])
                .set(st.parent_ds.len() as i64);
        }
        // "unchanged" keeps the last real outcome on the dashboard.
        let cds = match (&st.error, st.cds.as_deref()) {
            (Some(_), _) => Some("error"),
            (None, Some(line)) => Some(cds_state_label(line)),
            (None, None) => None,
        };
        if let Some(s) = cds.filter(|s| *s != "unchanged") {
            one_hot(&self.cds_state, c, CDS_STATES, s);
        }
        if let Some(line) = st.csync.as_deref() {
            one_hot(&self.csync_state, c, CSYNC_STATES, csync_state_label(line));
        }
    }

    pub fn record_update(&self, child: &str, rrtype: &str, res: &Result<()>) {
        let outcome = match res {
            Ok(()) => "ok",
            Err(e) if e.downcast_ref::<super::PrereqFailed>().is_some() => "prereq_failed",
            Err(_) => "error",
        };
        self.updates
            .with_label_values(&[child, rrtype, outcome])
            .inc();
    }

    pub fn record_confirm(&self, child: &str, ok: bool) {
        self.confirms
            .with_label_values(&[child, if ok { "ok" } else { "timeout" }])
            .inc();
    }

    pub fn record_dsync(&self, kind: &str, accepted: bool) {
        self.dsync_notify
            .with_label_values(&[kind, if accepted { "accepted" } else { "refused" }])
            .inc();
    }

    pub fn record_hook_task(&self, child: &str, action: &str, acked: bool) {
        self.hook_tasks
            .with_label_values(&[child, action, if acked { "acked" } else { "failed" }])
            .inc();
    }

    pub fn encode(&self) -> String {
        let mut buf = Vec::new();
        let _ = TextEncoder::new().encode(&self.registry.gather(), &mut buf);
        String::from_utf8(buf).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_labels() {
        assert_eq!(cds_state_label("in sync"), "in_sync");
        assert_eq!(
            cds_state_label("rollover pending: seen 1/2 times"),
            "pending"
        );
        assert_eq!(
            cds_state_label("rollover: parent DS set to 2 record(s)"),
            "changed"
        );
        assert_eq!(
            cds_state_label("rejected: child nameservers disagree on dual. type 48"),
            "inconsistent"
        );
        assert_eq!(
            cds_state_label("rejected: CDS not signed by a KSK"),
            "rejected"
        );
        assert_eq!(
            cds_state_label("insecure child; bootstrap disabled"),
            "bootstrap_disabled"
        );
        assert_eq!(cds_state_label("error: timeout"), "error");
        assert_eq!(cds_state_label("parent DS updated (+1 -0)"), "changed");
        assert_eq!(
            cds_state_label("CDS delete sentinel ignored (no go_insecure roll)"),
            "delete_ignored"
        );
        assert_eq!(
            csync_state_label("CSYNC ignored: child is insecure"),
            "skipped"
        );
        assert_eq!(
            csync_state_label("CSYNC applied: parent NS/glue updated"),
            "applied"
        );
        assert_eq!(
            csync_state_label("CSYNC skipped: already in sync"),
            "in_sync"
        );
        assert_eq!(csync_state_label("no CSYNC"), "no_csync");
        for s in CDS_STATES.iter().chain(CSYNC_STATES) {
            assert!(!s.is_empty());
        }
    }

    #[test]
    fn poll_is_exported_one_hot() {
        let m = metrics();
        let st = ChildStatus {
            child: "metrics-test.example.".into(),
            servers: vec!["a".into(), "b".into()],
            parent_ds: vec!["x".into()],
            cds: Some("in sync".into()),
            csync: Some("no CSYNC".into()),
            last_poll_unix: 1,
            ..Default::default()
        };
        m.record_poll(&st, 0.1);
        let text = m.encode();
        assert!(text.contains(
            "parent_agent_cds_state{child=\"metrics-test.example.\",state=\"in_sync\"} 1"
        ));
        assert!(text.contains(
            "parent_agent_cds_state{child=\"metrics-test.example.\",state=\"pending\"} 0"
        ));
        assert!(text.contains("parent_agent_child_servers{child=\"metrics-test.example.\"} 2"));
    }
}
