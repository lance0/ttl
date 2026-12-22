//! Program Status Protocol (OSC 7501): tells the terminal whether the
//! interactive TUI is working, idle, done or failed.
//! <https://www.superlogical.com/rex/docs/build/program-status>

use std::fmt::Write as _;
use std::io::{IsTerminal, Write, stdout};
use std::time::{Duration, Instant};

use crate::lookup::sanitize_display;
use crate::state::Session;
use crate::trace::receiver::SessionMap;
use crate::tui::app::{ReplayState, replay_current_ms};

/// The protocol's limit for a decoded `msg`; longer reports are discarded.
const MAX_MSG_BYTES: usize = 2048;

/// Shortest time between two reports of the same state, so a hop count that
/// moves during discovery cannot flood the terminal.
const MIN_INTERVAL: Duration = Duration::from_secs(1);

/// Time past the probe timeout for the receiver to count the last timeouts.
/// Shorter than the 500 ms after which a finished `-c` run closes the TUI.
const SETTLE_MARGIN: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Idle,
    Working,
    Done,
    Error,
    Clear,
}

/// One report. Each replaces the terminal's whole record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    state: State,
    progress: Option<u8>,
    msg: String,
}

impl Report {
    fn new(state: State, msg: impl Into<String>) -> Self {
        Self {
            state,
            progress: None,
            msg: msg.into(),
        }
    }
}

/// Build the escape sequence for `report`. The message can hold untrusted text
/// (names from DNS or a loaded file), so control characters are removed.
fn encode(report: &Report) -> String {
    let state = match report.state {
        State::Idle => "idle",
        State::Working => "working",
        State::Done => "done",
        State::Error => "error",
        State::Clear => "clear",
    };
    let mut out = format!("\x1b]7501;state={state}:app=ttl");
    if let Some(progress) = report.progress {
        let _ = write!(out, ":progress={}", progress.min(100));
    }
    let mut msg = sanitize_display(&report.msg);
    let mut end = msg.len().min(MAX_MSG_BYTES);
    while !msg.is_char_boundary(end) {
        end -= 1;
    }
    msg.truncate(end);
    if !msg.is_empty() {
        out.push_str(":msg=");
        out.push_str(&base64(msg.as_bytes()));
    }
    out.push_str("\x1b\\");
    out
}

/// Standard base64 with padding.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let byte = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let bits = byte(0) << 16 | byte(1) << 8 | byte(2);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(bits >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Write one report. A terminal that cannot be written to must not end the
/// trace, so failures are ignored.
fn send(out: &mut impl Write, report: &Report) {
    let _ = out
        .write_all(encode(report).as_bytes())
        .and_then(|()| out.flush());
}

/// Report that the interactive run failed.
pub fn report_error(error: &anyhow::Error) {
    if stdout().is_terminal() {
        send(
            &mut stdout(),
            &Report::new(State::Error, format!("{error:#}")),
        );
    }
}

/// Sends reports when they change. The default is disabled.
#[derive(Default)]
pub struct ProgramStatus {
    enabled: bool,
    last: Option<(Report, Instant)>,
}

impl ProgramStatus {
    /// Enabled only when stdout is a terminal.
    pub fn for_stdout() -> Self {
        Self {
            enabled: stdout().is_terminal(),
            last: None,
        }
    }

    /// Send `report` if it differs from the last one. A new state goes out at
    /// once; a new message or progress waits for [`MIN_INTERVAL`].
    pub fn update(&mut self, out: &mut impl Write, report: Report, now: Instant) {
        let due = self.last.as_ref().is_none_or(|(last, at)| {
            *last != report && (last.state != report.state || now - *at >= MIN_INTERVAL)
        });
        if self.enabled && due {
            send(out, &report);
            self.last = Some((report, now));
        }
    }

    /// End of the run: keep a finished result, otherwise clear. The last report
    /// decides, not the sessions: quitting makes the receivers count probes
    /// still in flight as timeouts, which would look like a settled run.
    pub fn finish(&mut self, out: &mut impl Write) {
        let last = self.last.take();
        if last.is_some_and(|(report, _)| report.state != State::Done) {
            send(out, &Report::new(State::Clear, ""));
        }
    }
}

/// What the run is doing now.
pub fn current(sessions: &SessionMap, replay: Option<&ReplayState>) -> Report {
    let sessions = sessions.read();
    let all = |f: fn(&Session) -> bool| sessions.values().all(|s| f(&s.read()));
    let single = (sessions.len() == 1)
        .then(|| sessions.values().next())
        .flatten();
    let targets = sessions.len();
    let label = || match single {
        Some(s) => trace_label(&s.read()),
        None => format!("{targets} targets"),
    };

    if targets == 0 {
        return Report::new(State::Idle, "No targets");
    }
    if let Some(replay) = replay {
        if replay.finished {
            return Report::new(State::Done, "Replay complete");
        }
        if replay.paused {
            return Report::new(State::Idle, "Paused");
        }
        let total = replay.events.last().map_or(0, |e| e.offset_ms);
        return Report {
            progress: Some(percent(replay_current_ms(replay).into(), total.into())),
            ..Report::new(State::Working, label())
        };
    }
    // A session loaded from a file: nothing runs.
    if all(|s| s.started_instant.is_none()) {
        return Report::new(State::Idle, label());
    }
    // The path MTU is the result the user asked for. Probing goes on after it,
    // but going back to `working` would withdraw the result.
    let mtus: Vec<u16> = sessions
        .values()
        .filter_map(|s| s.read().pmtud.as_ref()?.discovered_mtu)
        .collect();
    if mtus.len() == targets {
        return Report::new(
            State::Done,
            match mtus[..] {
                [mtu] => format!("Path MTU {mtu}"),
                _ => format!("Path MTU found for {targets} targets"),
            },
        );
    }
    // After the last round, replies can still arrive until the probe timeout.
    if all(rounds_done) && all(settled) {
        return Report::new(
            State::Done,
            match single {
                Some(s) => summary(&s.read()),
                None => {
                    let reached = sessions.values().filter(|s| s.read().complete).count();
                    format!("{targets} targets · {reached} reached")
                }
            },
        );
    }
    // Pause is per target: the run is idle only when nothing is left probing.
    if !all(|s| !s.paused) && all(|s| s.paused || rounds_done(s)) {
        return Report::new(State::Idle, "Paused");
    }
    let rounds = |f: fn(&Session, u64) -> u64| {
        let count = |s: &Session| s.config.count.map(|count| u128::from(f(s, count)));
        sessions
            .values()
            .map(|s| count(&s.read()))
            .sum::<Option<u128>>()
    };
    Report {
        progress: rounds(|s, count| s.rounds_completed.min(count))
            .zip(rounds(|_, count| count))
            .map(|(sent, total)| percent(sent, total)),
        ..Report::new(State::Working, label())
    }
}

fn percent(part: u128, total: u128) -> u8 {
    (part * 100 / total.max(1)).min(100) as u8
}

fn rounds_done(session: &Session) -> bool {
    session
        .config
        .count
        .is_some_and(|count| session.rounds_completed >= count)
}

/// Every probe was answered or timed out. Hop counts show that early, but they
/// leave out MTU probes and can miss an outcome (a stats reset during a send).
/// In those cases wait until the probe timeout has passed since the last round.
fn settled(session: &Session) -> bool {
    let counted = |h: &crate::state::Hop| h.sent <= h.received + h.timeouts;
    let expired = |at: Instant| at.elapsed() >= session.config.timeout + SETTLE_MARGIN;
    (session.pmtud.is_none() && session.hops.iter().all(counted))
        || session.last_round_at.is_some_and(expired)
}

/// `8.8.8.8 · 11 hops`: up to the destination, or to the farthest hop that
/// answered while the destination is unknown. No hop count before any reply.
fn trace_label(session: &Session) -> String {
    let farthest = || session.hops.iter().rfind(|h| h.received > 0).map(|h| h.ttl);
    let name = session.target.display_name();
    match session.dest_ttl.or_else(farthest) {
        Some(1) => format!("{name} · 1 hop"),
        Some(hops) => format!("{name} · {hops} hops"),
        None => name,
    }
}

/// `8.8.8.8 · 11 hops · 0.0% loss · 14.2 ms`, measured at the destination.
fn summary(session: &Session) -> String {
    let mut text = trace_label(session);
    let Some(hop) = session.dest_ttl.and_then(|ttl| session.hop(ttl)) else {
        // Nothing is known right after a stats reset.
        if session.total_sent > 0 {
            text.push_str(" · destination not reached");
        }
        return text;
    };
    let _ = write!(text, " · {:.1}% loss", hop.loss_pct());
    if let Some(stats) = hop.primary_stats().filter(|s| s.received > 0) {
        let _ = write!(text, " · {:.1} ms", stats.avg_rtt().as_secs_f64() * 1000.0);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::state::{PmtudPhase, PmtudState, SessionLock, Target};
    use std::net::IpAddr;
    use std::sync::Arc;

    fn report(state: State, progress: Option<u8>, msg: &str) -> Report {
        Report {
            progress,
            ..Report::new(state, msg)
        }
    }

    fn msg_of(sequence: &str) -> &str {
        let (_, msg) = sequence.split_once(":msg=").unwrap();
        msg.strip_suffix("\x1b\\").unwrap()
    }

    /// Sessions for `ips`, each with the destination answering at TTL 2.
    fn sessions(ips: &[&str], count: Option<u64>) -> SessionMap {
        let map = ips.iter().map(|ip| {
            let addr: IpAddr = ip.parse().unwrap();
            let config = Config {
                count,
                ..Config::default()
            };
            let mut session = Session::new(Target::new(ip.to_string(), addr), config);
            session.dest_ttl = Some(2);
            session.complete = true;
            let hop = session.hop_mut(2).unwrap();
            hop.record_sent();
            hop.record_response(addr, Duration::from_micros(14_200));
            (addr, Arc::new(SessionLock::new(session)))
        });
        Arc::new(parking_lot::RwLock::new(map.collect()))
    }

    fn edit(sessions: &SessionMap, ip: &str, f: impl FnOnce(&mut Session)) {
        f(&mut sessions.read()[&ip.parse::<IpAddr>().unwrap()].write());
    }

    /// What quitting sends after the current state was reported.
    fn finish(sessions: &SessionMap, replay: Option<&ReplayState>) -> String {
        let mut status = ProgramStatus {
            enabled: true,
            last: None,
        };
        let mut out = Vec::new();
        status.update(&mut out, current(sessions, replay), Instant::now());
        out.clear();
        status.finish(&mut out);
        String::from_utf8(out).unwrap()
    }

    const CLEAR: &str = "\x1b]7501;state=clear:app=ttl\x1b\\";

    #[test]
    fn encodes_exact_bytes_and_omits_absent_fields() {
        assert_eq!(
            encode(&report(State::Working, Some(40), "Pushing image")),
            "\x1b]7501;state=working:app=ttl:progress=40:msg=UHVzaGluZyBpbWFnZQ==\x1b\\"
        );
        assert_eq!(
            encode(&report(State::Idle, None, "Paused")),
            "\x1b]7501;state=idle:app=ttl:msg=UGF1c2Vk\x1b\\"
        );
        assert_eq!(encode(&report(State::Clear, None, "")), CLEAR);
    }

    #[test]
    fn base64_matches_rfc_4648_vectors() {
        for (input, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(input.as_bytes()), expected);
        }
        assert_eq!(base64(&[0xfb, 0xff, 0xfe]), "+//+");
    }

    #[test]
    fn control_characters_never_reach_the_message() {
        let hostile = "a\x1b]0;x\x07b\u{9b}c\u{9d}d\u{7f}e\r\n\tf\0";
        let sequence = encode(&report(State::Working, None, hostile));
        assert_eq!(msg_of(&sequence), base64(b"a]0;xbcdef"));
    }

    #[test]
    fn long_messages_are_cut_on_a_character_boundary() {
        // 1 + 3 * 683 = 2050 bytes: the limit falls inside the last character.
        let long = format!("x{}", "€".repeat(683));
        let sequence = encode(&report(State::Working, Some(100), &long));
        let kept = format!("x{}", "€".repeat(682));
        assert_eq!(kept.len(), 2047);
        assert_eq!(msg_of(&sequence), base64(kept.as_bytes()));
        assert!(sequence.len() <= 4096);
    }

    #[test]
    fn live_trace_states() {
        let ip = "8.8.8.8";
        let empty = sessions(&[], None);
        assert_eq!(current(&empty, None).state, State::Idle);
        assert_eq!(finish(&empty, None), CLEAR);

        let map = sessions(&[ip], None);
        let working = report(State::Working, None, "8.8.8.8 · 2 hops");
        assert_eq!(current(&map, None), working);
        assert_eq!(finish(&map, None), CLEAR);

        edit(&map, ip, |s| s.paused = true);
        let paused = report(State::Idle, None, "Paused");
        assert_eq!(current(&map, None), paused);
        assert_eq!(finish(&map, None), CLEAR, "quit while paused");

        // A loaded file has no live clock and nothing running.
        edit(&map, ip, |s| s.started_instant = None);
        assert_eq!(current(&map, None).state, State::Idle);
        assert_eq!(finish(&map, None), CLEAR);
    }

    #[test]
    fn counted_run_goes_from_progress_to_a_kept_summary() {
        let ip = "8.8.8.8";
        let map = sessions(&[ip], Some(3));
        edit(&map, ip, |s| s.rounds_completed = 2);
        assert_eq!(
            current(&map, None),
            report(State::Working, Some(66), "8.8.8.8 · 2 hops")
        );
        assert_eq!(finish(&map, None), CLEAR, "quit before the count");

        // A stats reset must not take the engine's rounds back.
        edit(&map, ip, |s| s.reset_stats());
        assert_eq!(current(&map, None).progress, Some(66));

        let map = sessions(&[ip], Some(3));
        edit(&map, ip, |s| {
            s.rounds_completed = 3;
            s.hop_mut(1).unwrap().record_sent();
        });
        assert_eq!(
            current(&map, None).progress,
            Some(100),
            "a probe is still in flight"
        );
        assert_eq!(finish(&map, None), CLEAR, "quit before the run settles");
        edit(&map, ip, |s| s.hop_mut(1).unwrap().record_timeout());
        let done = report(State::Done, None, "8.8.8.8 · 2 hops · 0.0% loss · 14.2 ms");
        assert_eq!(current(&map, None), done);
        assert_eq!(finish(&map, None), "", "the result is kept");
    }

    /// Quitting cancels the receivers, which count probes in flight as
    /// timeouts. That must not turn an unfinished run into a finished one.
    #[test]
    fn timeouts_flushed_by_the_quit_do_not_finish_the_run() {
        let ip = "8.8.8.8";
        let map = sessions(&[ip], Some(1));
        edit(&map, ip, |s| {
            s.record_round();
            s.hop_mut(1).unwrap().record_sent();
        });
        let mut status = ProgramStatus {
            enabled: true,
            last: None,
        };
        let mut out = Vec::new();
        status.update(&mut out, current(&map, None), Instant::now());
        edit(&map, ip, |s| s.hop_mut(1).unwrap().record_timeout());
        assert_eq!(current(&map, None).state, State::Done);
        out.clear();
        status.finish(&mut out);
        assert_eq!(String::from_utf8(out).unwrap(), CLEAR);
    }

    /// Hop counts leave out MTU probes, so one can still bring a result.
    #[test]
    fn a_counted_pmtud_run_waits_for_its_last_mtu_probe() {
        let ip = "8.8.8.8";
        let map = sessions(&[ip], Some(1));
        edit(&map, ip, |s| {
            s.pmtud = Some(PmtudState::new(false, false));
            s.record_round();
        });
        assert_eq!(current(&map, None).state, State::Working);
        assert_eq!(finish(&map, None), CLEAR);
    }

    /// A stats reset during a send leaves a probe that never gets an outcome.
    #[test]
    fn a_lost_outcome_does_not_hold_back_the_result() {
        let ip = "8.8.8.8";
        let map = sessions(&[ip], Some(1));
        edit(&map, ip, |s| {
            s.config.timeout = Duration::from_secs(60);
            s.record_round();
            s.hop_mut(1).unwrap().record_sent();
        });
        assert_eq!(current(&map, None).state, State::Working);
        edit(&map, ip, |s| s.config.timeout = Duration::ZERO);
        std::thread::sleep(SETTLE_MARGIN);
        assert_eq!(current(&map, None).state, State::Done);
        // A reset after the last round leaves nothing to say about the path.
        edit(&map, ip, |s| s.reset_stats());
        assert_eq!(current(&map, None), report(State::Done, None, ip));
    }

    #[test]
    fn several_targets_share_one_report() {
        let (a, b) = ("8.8.8.8", "1.1.1.1");
        let map = sessions(&[a, b], Some(4));
        edit(&map, a, |s| s.rounds_completed = 4);
        assert_eq!(
            current(&map, None),
            report(State::Working, Some(50), "2 targets")
        );
        // Pausing one target leaves the other probing; `a` is already done.
        edit(&map, a, |s| s.paused = true);
        assert_eq!(current(&map, None).state, State::Working);
        edit(&map, a, |s| s.paused = false);
        edit(&map, b, |s| s.paused = true);
        assert_eq!(current(&map, None).state, State::Idle);
        edit(&map, b, |s| s.rounds_completed = 4);
        assert_eq!(
            current(&map, None),
            report(State::Done, None, "2 targets · 2 reached")
        );
    }

    #[test]
    fn path_mtu_result_is_kept_while_the_trace_goes_on() {
        let ip = "8.8.8.8";
        let map = sessions(&[ip], None);
        edit(&map, ip, |s| s.pmtud = Some(PmtudState::new(false, false)));
        assert_eq!(current(&map, None).state, State::Working);
        edit(&map, ip, |s| {
            let pmtud = s.pmtud.as_mut().unwrap();
            pmtud.phase = PmtudPhase::Complete;
            pmtud.discovered_mtu = Some(1492);
        });
        let done = report(State::Done, None, "Path MTU 1492");
        assert_eq!(current(&map, None), done);
        edit(&map, ip, |s| s.paused = true);
        assert_eq!(current(&map, None), done);
        assert_eq!(finish(&map, None), "", "the result is kept");
        // `r` starts a new search.
        edit(&map, ip, |s| s.reset_stats());
        assert_eq!(finish(&map, None), CLEAR);
    }

    #[test]
    fn replay_states() {
        let map = sessions(&["8.8.8.8"], Some(3));
        let mut replay = ReplayState::new(
            vec![crate::state::ProbeEvent {
                offset_ms: 1000,
                ttl: 1,
                seq: 0,
                flow_id: 0,
                outcome: crate::state::ProbeOutcome::Timeout,
            }],
            0.1,
        );
        let playing = current(&map, Some(&replay));
        assert_eq!((playing.state, playing.progress), (State::Working, Some(0)));
        assert_eq!(finish(&map, Some(&replay)), CLEAR);
        replay.paused = true;
        assert_eq!(
            current(&map, Some(&replay)),
            report(State::Idle, None, "Paused")
        );
        assert_eq!(finish(&map, Some(&replay)), CLEAR);
        // Seeking to the end pauses and finishes at once.
        replay.finished = true;
        let done = report(State::Done, None, "Replay complete");
        assert_eq!(current(&map, Some(&replay)), done);
        assert_eq!(finish(&map, Some(&replay)), "");
    }

    #[test]
    fn only_changes_are_sent_and_only_so_often() {
        let start = Instant::now();
        let mut status = ProgramStatus {
            enabled: true,
            last: None,
        };
        let mut sent = |report: Report, ms: u64| {
            let mut out = Vec::new();
            status.update(&mut out, report, start + Duration::from_millis(ms));
            !out.is_empty()
        };
        assert!(sent(report(State::Working, None, "a"), 0));
        assert!(!sent(report(State::Working, None, "a"), 5000), "unchanged");
        assert!(sent(report(State::Working, None, "b"), 5000));
        assert!(!sent(report(State::Working, None, "c"), 5999), "too soon");
        assert!(sent(report(State::Working, None, "d"), 6000));
        assert!(sent(report(State::Idle, None, "Paused"), 6001), "new state");
    }

    #[test]
    fn quit_does_not_repeat_or_clear_a_finished_result() {
        let mut status = ProgramStatus {
            enabled: true,
            last: None,
        };
        let mut out = Vec::new();
        let done = report(State::Done, None, "Replay complete");
        status.update(&mut out, done.clone(), Instant::now());
        out.clear();
        status.finish(&mut out);
        assert!(out.is_empty());

        // Disabled (stdout is not a terminal): nothing at all.
        let mut disabled = ProgramStatus::default();
        disabled.update(&mut out, done, Instant::now());
        disabled.finish(&mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn a_failed_write_is_ignored() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        let mut status = ProgramStatus {
            enabled: true,
            last: None,
        };
        status.update(
            &mut Broken,
            report(State::Working, None, "a"),
            Instant::now(),
        );
        status.finish(&mut Broken);
    }
}
