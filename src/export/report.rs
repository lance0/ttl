use std::io::Write;

use crate::lookup::sanitize_display;
use crate::state::{Hop, ResponderStats, Session};

/// Width of the Host column; longer hostnames are cut with an ellipsis.
const HOST_WIDTH: usize = 46;

/// Cut `s` to at most `width` chars, ending in '…' when shortened.
fn fit(s: &str, width: usize) -> String {
    if s.chars().count() <= width {
        s.to_string()
    } else {
        s.chars().take(width - 1).chain(['…']).collect()
    }
}

/// Generate a text report similar to mtr --report
pub fn generate_report<W: Write>(session: &Session, mut writer: W) -> std::io::Result<()> {
    // Sanitize user-supplied strings to prevent terminal output injection
    let target_orig = sanitize_display(&session.target.original);
    let target_resolved = session.target.resolved.to_string();
    writeln!(
        writer,
        "ttl report for {} ({})",
        target_orig, target_resolved
    )?;
    writeln!(
        writer,
        "Started: {}",
        session.started_at.strftime("%Y-%m-%d %H:%M:%S UTC")
    )?;
    if let Some(ref iface) = session.config.interface {
        let safe_iface = sanitize_display(iface);
        writeln!(writer, "Interface: {}", safe_iface)?;
    }
    writeln!(writer)?;

    // Header
    writeln!(
        writer,
        "{:>3}  {:<HOST_WIDTH$} {:>6} {:>6} {:>8} {:>8} {:>8} {:>8} {:>8}",
        "#", "Host", "Loss%", "Sent", "Avg", "Min", "Max", "StdDev", "Jitter"
    )?;
    writeln!(writer, "{}", "-".repeat(116))?;

    // Only show hops up to the destination
    let max_ttl = session.dest_ttl.unwrap_or(session.config.max_ttl);
    for hop in &session.hops {
        if hop.sent == 0 || hop.ttl > max_ttl {
            continue;
        }

        let host = if let Some(stats) = hop.primary_stats() {
            if let Some(ref hostname) = stats.hostname {
                // Shorten the hostname, never the IP (at most 39 chars)
                let ip = stats.ip.to_string();
                let hostname = sanitize_display(hostname);
                format!("{} ({})", fit(&hostname, HOST_WIDTH - ip.len() - 3), ip)
            } else {
                stats.ip.to_string()
            }
        } else if hop.received == 0 {
            "* * *".to_string()
        } else {
            "???".to_string()
        };

        let (avg, min, max, stddev, jitter) = if let Some(stats) = hop.primary_stats() {
            if stats.received > 0 {
                (
                    format!("{:.1}ms", stats.avg_rtt().as_secs_f64() * 1000.0),
                    format!("{:.1}ms", stats.min_rtt.as_secs_f64() * 1000.0),
                    format!("{:.1}ms", stats.max_rtt.as_secs_f64() * 1000.0),
                    format!("{:.1}ms", stats.stddev().as_secs_f64() * 1000.0),
                    format!("{:.1}ms", stats.jitter().as_secs_f64() * 1000.0),
                )
            } else {
                ("-".into(), "-".into(), "-".into(), "-".into(), "-".into())
            }
        } else {
            ("-".into(), "-".into(), "-".into(), "-".into(), "-".into())
        };

        writeln!(
            writer,
            "{:>3}  {:<HOST_WIDTH$} {:>5.1}% {:>6} {:>8} {:>8} {:>8} {:>8} {:>8}",
            hop.ttl,
            host,
            hop.loss_pct(),
            hop.sent,
            avg,
            min,
            max,
            stddev,
            jitter
        )?;

        // Include every responder's extensions, including non-primary ECMP
        // responders, and keep shared reports stable across HashMap order.
        let mut responders: Vec<_> = hop.responders.values().collect();
        responders.sort_by_key(|stats| stats.ip);
        for stats in responders {
            write_extensions(&mut writer, stats)?;
        }
        write_flows(&mut writer, hop, session.config.src_port_base)?;
    }

    Ok(())
}

/// Every flow at a hop where at least one is clearly worse than the rest, so
/// the reader can compare them. Prints nothing for other hops.
fn write_flows<W: Write>(writer: &mut W, hop: &Hop, src_port_base: u16) -> std::io::Result<()> {
    let outliers = hop.flow_outliers();
    if outliers.is_empty() {
        return Ok(());
    }
    let mut flows: Vec<_> = hop.flow_paths.iter().collect();
    flows.sort_by_key(|(id, _)| **id);
    for (&id, flow) in flows {
        let loss = if flow.completed() > 0 {
            format!("{:.1}%", flow.loss_pct())
        } else {
            "-".into()
        };
        let avg = flow.avg_rtt().map_or_else(
            || "-".into(),
            |d| format!("{:.1}ms", d.as_secs_f64() * 1000.0),
        );
        let responder = flow
            .primary_responder
            .map_or_else(|| "-".into(), |ip| ip.to_string());
        let marker = outliers
            .iter()
            .find(|o| o.flow_id == id)
            .map(|o| format!("  <- {}", o.label()))
            .unwrap_or_default();
        writeln!(
            writer,
            "     Flow {:<2} [port {}]: loss {:>6}, avg {:>8}, {}{}",
            id,
            u32::from(src_port_base) + u32::from(id),
            loss,
            avg,
            responder,
            marker
        )?;
    }
    Ok(())
}

fn write_extensions<W: Write>(writer: &mut W, stats: &ResponderStats) -> std::io::Result<()> {
    if let Some(labels) = &stats.mpls_labels
        && !labels.is_empty()
    {
        let stack = labels
            .iter()
            .map(|label| {
                format!(
                    "{} (TC {}, S {}, TTL {})",
                    label.label,
                    label.exp,
                    u8::from(label.bottom),
                    label.ttl
                )
            })
            .collect::<Vec<_>>()
            .join(" -> ");
        writeln!(writer, "     MPLS [{}]: {}", stats.ip, stack)?;
    }
    if let Some(interfaces) = &stats.interface_info {
        for iface in interfaces {
            let mut fields = Vec::new();
            if let Some(name) = &iface.name {
                fields.push(format!("{:?}", sanitize_display(name)));
            }
            if let Some(ip) = iface.ip_addr {
                fields.push(format!("IP {}", ip));
            }
            if let Some(index) = iface.if_index {
                fields.push(format!("ifIndex {}", index));
            }
            if let Some(mtu) = iface.mtu {
                fields.push(format!("MTU {}", mtu));
            }
            let detail = if fields.is_empty() {
                "(no details)".into()
            } else {
                fields.join(", ")
            };
            writeln!(
                writer,
                "     Interface [{}] {}: {}",
                stats.ip,
                iface.role.as_str(),
                detail
            )?;
        }
    }
    Ok(())
}

/// Generate report to string
#[allow(dead_code, reason = "public library API")]
pub fn generate_report_string(session: &Session) -> String {
    let mut buf = Vec::new();
    generate_report(session, &mut buf).unwrap();
    String::from_utf8(buf).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::Config,
        state::{IcmpInterfaceInfo, InterfaceRole, MplsLabel, Target},
    };
    use std::time::Duration;

    fn session() -> Session {
        Session::new(
            Target::new("example.test".into(), "192.0.2.10".parse().unwrap()),
            Config::default(),
        )
    }

    #[test]
    fn saved_hostname_control_characters_are_stripped() {
        let mut session = session();
        let hop = session.hop_mut(1).unwrap();
        hop.record_sent();
        hop.record_response("192.0.2.1".parse().unwrap(), Duration::from_millis(5));
        hop.responders.values_mut().next().unwrap().hostname =
            Some("a\u{1b}b\u{7}c\u{9b}d\ne".into());
        let report = generate_report_string(&session);
        assert!(report.contains("abcde (192.0.2.1)"), "{report:?}");
    }

    #[test]
    fn long_hostnames_keep_columns_aligned() {
        let mut session = session();
        for (ttl, ip, name) in [
            (1, "192.0.2.1", "gw.example"),
            (
                2,
                "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
                "a-very-long-reverse-dns-name.core.region.example.net",
            ),
        ] {
            let hop = session.hop_mut(ttl).unwrap();
            hop.record_sent();
            hop.record_response(ip.parse().unwrap(), Duration::from_millis(5));
            hop.responders.values_mut().next().unwrap().hostname = Some(name.into());
        }
        let report = generate_report_string(&session);
        let rows: Vec<&str> = report.lines().filter(|l| l.contains("0.0%")).collect();
        assert_eq!(rows.len(), 2);
        let col = |l: &str| l.chars().position(|c| c == '%');
        assert_eq!(
            col(rows[0]),
            col(rows[1]),
            "Loss% column misaligned:\n{report}"
        );
        assert!(rows[1].contains("…"));
        assert!(rows[1].contains("(2001:db8:ffff:ffff:ffff:ffff:ffff:ffff)"));
    }

    #[test]
    fn report_includes_full_interface_details_and_mpls() {
        let mut session = session();
        let hop = session.hop_mut(1).unwrap();
        hop.record_sent();
        let interfaces = [
            InterfaceRole::IncomingIp,
            InterfaceRole::SubIpComponent,
            InterfaceRole::OutgoingIp,
            InterfaceRole::IpNextHop,
        ]
        .map(|role| IcmpInterfaceInfo {
            role,
            if_index: Some(1000001),
            ip_addr: Some("2001:db8::1".parse().unwrap()),
            name: Some("Ethernet123/456@a-router-with-a-long-hostname.example.net".into()),
            mtu: Some(9000),
        })
        .to_vec();
        hop.record_response_with_extensions(
            "192.0.2.1".parse().unwrap(),
            Duration::from_millis(5),
            Some(vec![MplsLabel {
                label: 416760,
                exp: 3,
                bottom: true,
                ttl: 1,
            }]),
            Some(interfaces),
        );
        let report = generate_report_string(&session);
        for role in ["Incoming", "Sub-IP", "Outgoing", "Next-Hop"] {
            assert!(report.contains(&format!("Interface [192.0.2.1] {role}:")));
        }
        assert!(report.contains("Ethernet123/456@a-router-with-a-long-hostname.example.net"));
        assert!(report.contains("IP 2001:db8::1, ifIndex 1000001, MTU 9000"));
        assert!(report.contains("MPLS [192.0.2.1]: 416760 (TC 3, S 1, TTL 1)"));
        assert!(report.contains("0.0%"));
    }

    #[test]
    fn report_keeps_secondary_responder_extensions_in_ip_order() {
        let mut session = session();
        let hop = session.hop_mut(1).unwrap();
        for ip in ["2001:db8::2", "2001:db8::1", "2001:db8::2"] {
            hop.record_sent();
            hop.record_response_with_extensions(
                ip.parse().unwrap(),
                Duration::from_millis(5),
                None,
                Some(vec![IcmpInterfaceInfo {
                    role: InterfaceRole::IncomingIp,
                    if_index: None,
                    ip_addr: None,
                    name: None,
                    mtu: Some(1500),
                }]),
            );
        }
        let report = generate_report_string(&session);
        let first = report.find("Interface [2001:db8::1]").unwrap();
        let second = report.find("Interface [2001:db8::2]").unwrap();
        assert!(first < second);
        assert!(!report.contains("ifIndex"));
    }

    #[test]
    fn report_sanitizes_remote_interface_names() {
        let mut stats = ResponderStats::new("192.0.2.1".parse().unwrap());
        stats.interface_info = Some(vec![IcmpInterfaceInfo {
            role: InterfaceRole::IncomingIp,
            if_index: None,
            ip_addr: None,
            name: Some("eth\x1b[31m\n\t\u{0085}1".into()),
            mtu: None,
        }]);
        let mut bytes = Vec::new();
        write_extensions(&mut bytes, &stats).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(text.contains("eth[31m1"));
        assert!(!text.contains('\x1b'));
    }

    /// Report for one hop with four flows; flow 2 loses `lost` of its 40 probes.
    fn flow_report(lost: u32) -> String {
        let mut session = session();
        let ip = "192.0.2.1".parse().unwrap();
        let hop = session.hop_mut(1).unwrap();
        for i in 0..40 {
            for flow in 0..4 {
                hop.record_sent();
                hop.record_flow_sent(flow);
                if flow == 2 && i < lost {
                    hop.record_timeout();
                    hop.record_flow_timeout(flow);
                } else {
                    hop.record_response(ip, Duration::from_millis(5));
                    hop.record_flow_response(flow, ip, Duration::from_millis(5));
                }
            }
        }
        generate_report_string(&session)
    }

    #[test]
    fn report_lists_all_flows_when_one_is_flagged() {
        let report = flow_report(20);
        let flows: Vec<_> = report.lines().filter(|l| l.contains("Flow ")).collect();
        assert_eq!(
            flows,
            [
                "     Flow 0  [port 50000]: loss   0.0%, avg    5.0ms, 192.0.2.1",
                "     Flow 1  [port 50001]: loss   0.0%, avg    5.0ms, 192.0.2.1",
                "     Flow 2  [port 50002]: loss  50.0%, avg    5.0ms, 192.0.2.1  <- lossy",
                "     Flow 3  [port 50003]: loss   0.0%, avg    5.0ms, 192.0.2.1",
            ]
        );
        // No reply on the bad flow: no RTT and no responder to show.
        let report = flow_report(40);
        assert!(
            report.contains("Flow 2  [port 50002]: loss 100.0%, avg        -, -  <- lossy"),
            "{report}"
        );
    }

    #[test]
    fn report_omits_flows_when_none_is_flagged() {
        let report = flow_report(1);
        assert!(report.contains("192.0.2.1"));
        assert!(!report.contains("Flow "), "{report}");
    }

    #[test]
    fn report_without_extensions_has_no_extra_rows() {
        let mut session = session();
        let hop = session.hop_mut(1).unwrap();
        hop.record_sent();
        hop.record_response("192.0.2.1".parse().unwrap(), Duration::from_millis(5));
        let report = generate_report_string(&session);
        assert!(!report.contains("Interface ["));
        assert!(!report.contains("MPLS ["));
        assert!(report.contains("192.0.2.1"));
        assert!(report.contains("5.0ms"));
    }

    #[test]
    fn started_line_is_utc_whole_seconds() {
        let mut session = session();
        session.started_at = "2026-01-02T03:04:05.273423980Z".parse().unwrap();
        let report = generate_report_string(&session);
        assert_eq!(
            report.lines().nth(1),
            Some("Started: 2026-01-02 03:04:05 UTC")
        );
    }
}
