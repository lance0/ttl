use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::ops::{Deref, DerefMut};
use std::time::Duration;

use parking_lot::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::config::Config;

/// Window size for recent RTT/result tracking (used for sparklines, jitter calculation)
const RECENT_WINDOW_SIZE: usize = 60;

/// Identifies a specific probe for correlation
#[derive(Debug, Clone, Copy, Hash, Eq, PartialEq)]
pub struct ProbeId {
    pub ttl: u8,
    pub seq: u8,
}

impl ProbeId {
    pub fn new(ttl: u8, seq: u8) -> Self {
        Self { ttl, seq }
    }

    /// Encode TTL and sequence into a 16-bit value for ICMP sequence field
    pub fn to_sequence(self) -> u16 {
        ((self.ttl as u16) << 8) | (self.seq as u16)
    }

    /// Decode from a 16-bit ICMP sequence field
    pub fn from_sequence(seq: u16) -> Self {
        Self {
            ttl: (seq >> 8) as u8,
            seq: (seq & 0xFF) as u8,
        }
    }
}

/// ICMP response type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IcmpResponseType {
    EchoReply,
    /// Time Exceeded (ICMP type 11). Code 0 = TTL exceeded, Code 1 = fragment reassembly exceeded
    TimeExceeded(u8),
    DestUnreachable(u8),
    /// ICMPv6 Type 2 - Packet Too Big (for PMTUD)
    PacketTooBig,
    /// ICMPv6 Type 4 - Parameter Problem (code only; the pointer is not kept)
    ParameterProblem(u8),
}

/// MPLS label from ICMP extension (RFC 4950)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MplsLabel {
    /// Label value (20 bits, 0-1048575)
    pub label: u32,
    /// Traffic Class / Experimental bits (3 bits, 0-7)
    pub exp: u8,
    /// Bottom of stack flag
    pub bottom: bool,
    /// TTL value (8 bits)
    pub ttl: u8,
}

impl MplsLabel {
    /// Parse a 4-byte MPLS label entry
    pub fn from_bytes(data: &[u8; 4]) -> Self {
        // MPLS label format (32 bits):
        // [Label (20 bits)][Exp (3 bits)][S (1 bit)][TTL (8 bits)]
        let word = u32::from_be_bytes(*data);
        Self {
            label: word >> 12,
            exp: ((word >> 9) & 0x7) as u8,
            bottom: ((word >> 8) & 0x1) == 1,
            ttl: (word & 0xFF) as u8,
        }
    }
}

/// Interface role in RFC 5837 extension
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceRole {
    /// IP interface upon which datagram arrived (0)
    IncomingIp,
    /// Sub-IP component of incoming IP interface (1)
    SubIpComponent,
    /// IP interface through which datagram would have been forwarded (2)
    OutgoingIp,
    /// IP next hop to which datagram would have been forwarded (3)
    IpNextHop,
}

impl InterfaceRole {
    /// Short display name for TUI/CLI (e.g., "Incoming", "Outgoing")
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::IncomingIp => "Incoming",
            Self::SubIpComponent => "Sub-IP",
            Self::OutgoingIp => "Outgoing",
            Self::IpNextHop => "Next-Hop",
        }
    }
}

/// Interface and next-hop identification from ICMP extension (RFC 5837)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcmpInterfaceInfo {
    /// Role of the interface
    pub role: InterfaceRole,
    /// SNMP MIB-II ifIndex (RFC 2863), if present
    #[serde(skip_serializing_if = "Option::is_none")]
    pub if_index: Option<u32>,
    /// IP address associated with the interface, if present
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_addr: Option<IpAddr>,
    /// Human-readable interface name (e.g. MIB-II ifName), if present
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// MTU of the interface, if present
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
}

/// ASN information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AsnInfo {
    pub number: u32,
    pub name: String,
    pub prefix: Option<String>,
}

/// Geolocation information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoInfo {
    pub city: Option<String>,
    pub region: Option<String>,
    pub country: String,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
}

/// Internet Exchange information (from PeeringDB)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IxInfo {
    /// IX name (e.g., "DE-CIX Frankfurt", "Equinix Ashburn")
    pub name: String,
    /// City where the IX is located
    pub city: Option<String>,
    /// Country code
    pub country: Option<String>,
}

/// Statistics for a single responder IP at a given TTL hop.
///
/// Each hop in the traceroute path may have multiple responders (ECMP load balancing),
/// so `HopState` tracks one `ResponderStats` per unique IP address seen at that hop.
/// Tracks latency metrics (min/avg/max/stddev), jitter (RFC 3550), loss rate, and
/// enrichment data (hostname, ASN, geolocation, IX info, MPLS labels).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponderStats {
    pub ip: IpAddr,
    pub hostname: Option<String>,
    pub asn: Option<AsnInfo>,
    pub geo: Option<GeoInfo>,
    /// Internet Exchange info (from PeeringDB)
    pub ix: Option<IxInfo>,

    /// MPLS labels from ICMP extensions (RFC 4950)
    pub mpls_labels: Option<Vec<MplsLabel>>,
    /// Interface and next-hop identification from ICMP extensions (RFC 5837)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface_info: Option<Vec<IcmpInterfaceInfo>>,

    // Counters
    // Note: sent is kept for JSON schema compatibility but not used in TUI
    // (we can't attribute probes to responders before receiving a reply;
    // use Hop.sent for hop-level probe counts)
    pub sent: u64,
    pub received: u64,

    // Latency stats (Welford's online algorithm)
    #[serde(with = "duration_serde")]
    pub min_rtt: Duration,
    #[serde(with = "duration_serde")]
    pub max_rtt: Duration,
    pub mean_rtt: f64, // microseconds
    pub m2: f64,       // for stddev calculation

    // Jitter (RFC 3550)
    pub jitter: f64,     // microseconds (smoothed)
    pub jitter_avg: f64, // microseconds (running average)
    pub jitter_max: f64, // microseconds (maximum observed)
    /// Most recent RTT sample for this responder (live-only; not persisted in replay JSON).
    #[serde(skip)]
    pub last_rtt: Option<Duration>,

    // Rolling window for sparkline
    #[serde(skip)]
    pub recent: VecDeque<Option<Duration>>,

    // Sample history for percentile calculations
    #[serde(skip)]
    pub samples: VecDeque<Duration>,
}

impl ResponderStats {
    pub fn new(ip: IpAddr) -> Self {
        Self {
            ip,
            hostname: None,
            asn: None,
            geo: None,
            ix: None,
            mpls_labels: None,
            interface_info: None,
            sent: 0,
            received: 0,
            min_rtt: Duration::MAX,
            max_rtt: Duration::ZERO,
            mean_rtt: 0.0,
            m2: 0.0,
            jitter: 0.0,
            jitter_avg: 0.0,
            jitter_max: 0.0,
            last_rtt: None,
            recent: VecDeque::with_capacity(RECENT_WINDOW_SIZE),
            samples: VecDeque::with_capacity(256),
        }
    }

    /// Maximum samples to keep for percentile calculations
    const MAX_SAMPLES: usize = 256;

    /// Update stats with a new RTT sample
    pub fn record_response(&mut self, rtt: Duration) {
        self.received += 1;

        let rtt_micros = rtt.as_micros() as f64;

        // Update min/max
        if rtt < self.min_rtt {
            self.min_rtt = rtt;
        }
        if rtt > self.max_rtt {
            self.max_rtt = rtt;
        }

        // Welford's online algorithm for mean and variance
        let delta = rtt_micros - self.mean_rtt;
        self.mean_rtt += delta / self.received as f64;
        let delta2 = rtt_micros - self.mean_rtt;
        self.m2 += delta * delta2;

        // Jitter calculation uses RFC 3550-inspired smoothed variance:
        //
        // What we measure: RTT variance (|RTT_n - RTT_n-1|), the absolute difference
        // between consecutive round-trip times. This is NOT inter-packet arrival
        // jitter (which would measure timing between received packets).
        //
        // Three metrics tracked:
        // - jitter (smoothed): EWMA with 1/16 factor per RFC 3550
        //   Formula: jitter += (|RTT_diff| - jitter) / 16
        //   Smooths out spikes while tracking trends
        //
        // - jitter_avg: Running mean of all jitter observations (Welford-style)
        //   Shows overall average RTT variance across session
        //
        // - jitter_max: Largest single RTT change observed
        //   Captures worst-case latency spike
        //
        // Interpretation: High jitter indicates network path instability from
        // congestion, route changes, bufferbloat, or load balancing. Stable
        // paths typically show jitter < 5-10% of average RTT.
        if let Some(last) = self.last_rtt {
            let diff = (rtt_micros - last.as_micros() as f64).abs();
            // Smoothed jitter (RFC 3550)
            self.jitter += (diff - self.jitter) / 16.0;
            // Maximum jitter
            if diff > self.jitter_max {
                self.jitter_max = diff;
            }
            // Average jitter (running mean using Welford-style update)
            // Note: jitter samples start at received=2, so use (received-1) for count
            let jitter_count = (self.received - 1) as f64;
            self.jitter_avg += (diff - self.jitter_avg) / jitter_count;
        }
        self.last_rtt = Some(rtt);

        // Rolling window for sparkline
        self.recent.push_back(Some(rtt));
        if self.recent.len() > RECENT_WINDOW_SIZE {
            self.recent.pop_front();
        }

        // Sample history for percentiles
        self.samples.push_back(rtt);
        if self.samples.len() > Self::MAX_SAMPLES {
            self.samples.pop_front();
        }
    }

    /// Record a timeout (no response) - updates sparkline only
    #[allow(dead_code, reason = "public library API")]
    pub fn record_timeout(&mut self) {
        self.recent.push_back(None);
        if self.recent.len() > RECENT_WINDOW_SIZE {
            self.recent.pop_front();
        }
    }

    /// Average RTT
    pub fn avg_rtt(&self) -> Duration {
        Duration::from_micros(self.mean_rtt as u64)
    }

    /// Standard deviation
    pub fn stddev(&self) -> Duration {
        if self.received < 2 {
            return Duration::ZERO;
        }
        let variance = self.m2 / self.received as f64;
        Duration::from_micros(variance.sqrt() as u64)
    }

    /// Smoothed jitter (RFC 3550)
    pub fn jitter(&self) -> Duration {
        Duration::from_micros(self.jitter as u64)
    }

    /// Average jitter
    pub fn jitter_avg(&self) -> Duration {
        Duration::from_micros(self.jitter_avg as u64)
    }

    /// Maximum jitter
    pub fn jitter_max(&self) -> Duration {
        Duration::from_micros(self.jitter_max as u64)
    }

    /// Most recent RTT sample for this responder (live-only; replay returns `None`).
    pub fn last_rtt(&self) -> Option<Duration> {
        self.last_rtt
    }

    /// Calculate a percentile from sample history
    /// p should be in range 0.0-100.0
    pub fn percentile(&self, p: f64) -> Option<Duration> {
        if self.samples.is_empty() {
            return None;
        }
        let mut sorted: Vec<_> = self.samples.iter().copied().collect();
        sorted.sort();
        let idx = ((p / 100.0) * (sorted.len() - 1) as f64).round() as usize;
        Some(sorted[idx.min(sorted.len() - 1)])
    }

    /// 50th percentile (median)
    pub fn p50(&self) -> Option<Duration> {
        self.percentile(50.0)
    }

    /// 95th percentile
    pub fn p95(&self) -> Option<Duration> {
        self.percentile(95.0)
    }

    /// 99th percentile
    pub fn p99(&self) -> Option<Duration> {
        self.percentile(99.0)
    }
}

/// Per-flow path statistics at a hop (for Paris/Dublin traceroute ECMP detection)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FlowPathStats {
    /// Probes sent on this flow
    pub sent: u64,
    /// Responses received on this flow
    pub received: u64,
    /// Timed-out probes on this flow
    #[serde(default)]
    pub timeouts: u64,
    /// Primary responder seen on this flow (most common)
    pub primary_responder: Option<IpAddr>,
    /// Count of responses per responder IP on this flow
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub responder_counts: HashMap<IpAddr, u64>,
    /// RTTs in `mean_rtt` and `m2`. Kept apart from `received` because
    /// sessions saved before per-flow RTT have replies but no RTT data.
    #[serde(default)]
    pub rtt_samples: u64,
    /// Mean RTT in microseconds (Welford's online algorithm)
    #[serde(default)]
    pub mean_rtt: f64,
    /// Sum of squared RTT deviations from the mean, for the variance
    #[serde(default)]
    pub m2: f64,
}

impl FlowPathStats {
    /// Completed probes a flow needs before it is compared with the others
    const OUTLIER_MIN_COMPLETED: u64 = 20;
    /// RTT samples needed on each side of a latency comparison
    const OUTLIER_MIN_RTT_SAMPLES: f64 = 20.0;
    /// Extra loss that matters, as a fraction (10 percentage points)
    const OUTLIER_LOSS_MARGIN: f64 = 0.10;
    /// Extra latency that matters: the larger of 1 ms and 10% of the others' mean
    const OUTLIER_RTT_MARGIN_US: f64 = 1000.0;
    const OUTLIER_RTT_MARGIN_RATIO: f64 = 0.10;
    /// Standard errors a flow must be above the others. Up to 16 flows at
    /// every hop are re-checked on each redraw, so the usual 2 or 3 would
    /// regularly flag a healthy flow by chance.
    const OUTLIER_Z: f64 = 4.0;

    #[allow(dead_code, reason = "public library API")]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a probe was sent on this flow
    pub fn record_sent(&mut self) {
        self.sent += 1;
    }

    /// Record a response from a responder on this flow
    pub fn record_response(&mut self, responder: IpAddr, rtt: Duration) {
        self.received += 1;

        let rtt_micros = rtt.as_micros() as f64;
        self.rtt_samples += 1;
        let delta = rtt_micros - self.mean_rtt;
        self.mean_rtt += delta / self.rtt_samples as f64;
        self.m2 += delta * (rtt_micros - self.mean_rtt);

        let count = self.responder_counts.entry(responder).or_insert(0);
        *count += 1;
        self.update_primary();
    }

    /// Primary responder is the most frequent one on this flow.
    fn update_primary(&mut self) {
        self.primary_responder = self
            .responder_counts
            .iter()
            .max_by_key(|(_, c)| *c)
            .map(|(ip, _)| *ip);
    }

    /// Record a timeout on this flow
    pub fn record_timeout(&mut self) {
        self.timeouts += 1;
    }

    /// Probes with a known outcome (excludes in-flight probes)
    pub fn completed(&self) -> u64 {
        self.received + self.timeouts
    }

    /// Loss percentage for this flow (based on completed probes only)
    pub fn loss_pct(&self) -> f64 {
        let completed = self.completed();
        if completed == 0 {
            0.0
        } else {
            (self.timeouts as f64 / completed as f64) * 100.0
        }
    }

    /// Average RTT, or `None` when no RTT was recorded for this flow
    pub fn avg_rtt(&self) -> Option<Duration> {
        (self.rtt_samples > 0).then(|| Duration::from_micros(self.mean_rtt as u64))
    }

    /// Whether this flow loses clearly more probes than `others` combined.
    fn is_lossier_than<'a>(&self, others: impl Iterator<Item = &'a Self>) -> bool {
        let (mut lost, mut n) = (0.0, 0.0);
        for flow in others {
            lost += flow.timeouts as f64;
            n += flow.completed() as f64;
        }
        let (own_lost, own_n) = (self.timeouts as f64, self.completed() as f64);
        if n == 0.0 || own_n == 0.0 {
            return false;
        }
        // Two-proportion z-test, multiplied out so nothing divides by zero.
        let excess = own_lost / own_n - lost / n;
        let pooled = (own_lost + lost) / (own_n + n);
        let std_err = (pooled * (1.0 - pooled) * (1.0 / own_n + 1.0 / n)).sqrt();
        // The tolerance keeps an exact match from being lost to float rounding:
        // 0.3 - 0.2 is slightly below 0.1.
        excess >= Self::OUTLIER_LOSS_MARGIN - 1e-9 && excess >= Self::OUTLIER_Z * std_err
    }

    /// Whether this flow's mean RTT is clearly above that of `others` combined.
    fn is_slower_than<'a>(&self, others: impl Iterator<Item = &'a Self>) -> bool {
        // Merge the others' running mean and variance (parallel Welford).
        let (mut n, mut mean, mut m2) = (0.0, 0.0, 0.0);
        for flow in others.filter(|f| f.rtt_samples > 0) {
            let flow_n = flow.rtt_samples as f64;
            let delta = flow.mean_rtt - mean;
            let total = n + flow_n;
            m2 += flow.m2 + delta * delta * n * flow_n / total;
            mean += delta * flow_n / total;
            n = total;
        }
        let own_n = self.rtt_samples as f64;
        if own_n < Self::OUTLIER_MIN_RTT_SAMPLES || n < Self::OUTLIER_MIN_RTT_SAMPLES {
            return false;
        }
        let excess = self.mean_rtt - mean;
        let margin = Self::OUTLIER_RTT_MARGIN_US.max(mean * Self::OUTLIER_RTT_MARGIN_RATIO);
        // Welch standard error; zero variance leaves only the margin check.
        let std_err = (self.m2 / (own_n - 1.0) / own_n + m2 / (n - 1.0) / n).sqrt();
        excess >= margin && excess >= Self::OUTLIER_Z * std_err
    }
}

/// A flow clearly worse than the other flows at the same hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowOutlier {
    pub flow_id: u8,
    /// Loses clearly more probes than the other flows
    pub lossy: bool,
    /// Clearly higher mean RTT than the other flows
    pub slow: bool,
}

impl FlowOutlier {
    /// Marker text shown next to the flow
    pub fn label(self) -> &'static str {
        match (self.lossy, self.slow) {
            (true, true) => "lossy, slow",
            (true, false) => "lossy",
            (false, true) => "slow",
            (false, false) => "",
        }
    }
}

/// ECMP classification for a hop.
///
/// - `PerFlow`: Different flows consistently map to different primary responders.
/// - `PerPacket`: Responses rotate between responders regardless of flow affinity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcmpKind {
    None,
    PerFlow,
    PerPacket,
}

/// NAT detection information for a hop
///
/// Tracks source port matches and rewrites to detect NAT devices.
/// When NAT rewrites source ports, multi-flow ECMP detection may be affected.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NatInfo {
    /// Number of probes where source port matched (no NAT)
    pub port_matched: u64,
    /// Number of probes where source port was rewritten (NAT detected)
    pub port_rewritten: u64,
    /// Sample of rewritten ports: (original, returned) - limited to MAX_SAMPLES
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rewrite_samples: Vec<(u16, u16)>,
}

impl NatInfo {
    /// Maximum number of rewrite samples to store
    const MAX_SAMPLES: usize = 10;

    /// Record a port match (no NAT)
    pub fn record_match(&mut self) {
        self.port_matched += 1;
    }

    /// Record a port rewrite (NAT detected)
    pub fn record_rewrite(&mut self, original: u16, returned: u16) {
        self.port_rewritten += 1;
        if self.rewrite_samples.len() < Self::MAX_SAMPLES {
            self.rewrite_samples.push((original, returned));
        }
    }

    /// True if NAT is detected (any port rewrite observed)
    pub fn has_nat(&self) -> bool {
        self.port_rewritten > 0
    }

    /// NAT detection confidence (percentage of probes with rewritten ports)
    pub fn nat_percentage(&self) -> f64 {
        let total = self.port_matched + self.port_rewritten;
        if total == 0 {
            0.0
        } else {
            (self.port_rewritten as f64 / total as f64) * 100.0
        }
    }

    /// Total number of NAT checks performed
    pub fn total_checks(&self) -> u64 {
        self.port_matched + self.port_rewritten
    }
}

/// A detected route change (flap) at a hop
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteChange {
    /// Previous primary responder IP
    pub from_ip: IpAddr,
    /// New primary responder IP
    pub to_ip: IpAddr,
    /// Response count when change was detected
    pub at_seq: u64,
}

/// A recorded probe event for replay animation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeEvent {
    /// Milliseconds since session start
    pub offset_ms: u64,
    /// TTL of the probe
    pub ttl: u8,
    /// Sequence number for probe correlation
    #[serde(default)]
    pub seq: u8,
    /// Flow ID for multi-flow ECMP tracking
    #[serde(default)]
    pub flow_id: u8,
    /// Probe outcome
    #[serde(flatten)]
    pub outcome: ProbeOutcome,
}

/// Outcome of a probe (reply or timeout)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ProbeOutcome {
    /// Received a reply from a hop
    #[serde(rename = "reply")]
    Reply {
        /// IP address of the responder
        addr: IpAddr,
        /// Round-trip time in microseconds
        rtt_us: u64,
    },
    /// Probe timed out with no response
    #[serde(rename = "timeout")]
    Timeout,
    /// Late reply received after timeout was already recorded
    #[serde(rename = "late_reply")]
    LateReply {
        /// IP address of the responder
        addr: IpAddr,
        /// Round-trip time in microseconds
        rtt_us: u64,
    },
}

/// Asymmetric routing detection information for a hop
///
/// Detects when the return path (from router back to us) differs from the
/// forward path by analyzing the TTL of ICMP responses.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AsymmetryInfo {
    /// Count of samples with detected asymmetry (diff >= threshold)
    pub asymmetric_samples: u64,
    /// Count of samples without asymmetry
    pub symmetric_samples: u64,
    /// Whether asymmetry is suspected (>50% of samples after min threshold)
    pub suspected: bool,
    /// Confidence level (asymmetric_samples / total_samples)
    pub confidence: f64,
    /// Average difference between forward and return hops
    pub avg_hop_difference: f64,
    /// Most recent return hop estimate
    pub last_return_hops: Option<u8>,
    /// Variance of hop difference (high variance = return-path ECMP)
    pub variance: f64,
    /// Internal: M2 for Welford's variance algorithm
    #[serde(skip)]
    m2: f64,
    /// Internal: mean hop difference for Welford's algorithm
    #[serde(skip)]
    mean_diff: f64,
}

impl AsymmetryInfo {
    /// Asymmetry threshold: flag if |return_hops - forward_ttl| >= this
    const ASYMMETRY_THRESHOLD: i16 = 3;
    /// Minimum samples before flagging asymmetry
    const MIN_SAMPLES: u64 = 5;

    /// Record a response TTL observation
    pub fn record_response(&mut self, forward_ttl: u8, response_ttl: u8, ipv6: bool) {
        let return_hops = estimate_return_hops(response_ttl, ipv6);
        let diff = (return_hops as i16 - forward_ttl as i16).abs();

        // Track mean and variance using Welford's algorithm
        let n = (self.asymmetric_samples + self.symmetric_samples + 1) as f64;
        let delta = diff as f64 - self.mean_diff;
        self.mean_diff += delta / n;
        let delta2 = diff as f64 - self.mean_diff;
        self.m2 += delta * delta2;
        self.variance = if n > 1.0 { self.m2 / (n - 1.0) } else { 0.0 };

        // Update average hop difference
        let total = self.asymmetric_samples + self.symmetric_samples;
        self.avg_hop_difference =
            (self.avg_hop_difference * total as f64 + diff as f64) / (total + 1) as f64;

        // Classify this sample
        if diff >= Self::ASYMMETRY_THRESHOLD {
            self.asymmetric_samples += 1;
        } else {
            self.symmetric_samples += 1;
        }

        self.last_return_hops = Some(return_hops);

        // Update detection status
        let total = self.asymmetric_samples + self.symmetric_samples;
        if total >= Self::MIN_SAMPLES {
            self.confidence = self.asymmetric_samples as f64 / total as f64;
            // Require >50% of samples to show asymmetry
            self.suspected = self.confidence > 0.5;
        }
    }
}

/// Estimate the number of return hops based on observed response TTL
///
/// Uses common initial TTL defaults to estimate how many hops the response
/// traveled. Picks the smallest default >= observed TTL.
fn estimate_return_hops(response_ttl: u8, _ipv6: bool) -> u8 {
    // Common initial TTL/hop-limit defaults by OS/device type
    // Must be sorted ascending for find() to work correctly
    // IPv4 and IPv6 share the same common defaults:
    //   64: Linux, macOS, most Unix
    //   128: Windows
    //   255: Network equipment (routers, switches)
    let defaults: &[u8] = &[64, 128, 255];

    // Find smallest default >= response_ttl
    let init_ttl = defaults
        .iter()
        .copied()
        .find(|&d| d >= response_ttl)
        .unwrap_or(255);

    init_ttl.saturating_sub(response_ttl)
}

/// TTL manipulation detection info for a hop
///
/// Detects middleboxes (firewalls, proxies, NAT, MPLS tunnels) that manipulate
/// IP TTL values by analyzing the quoted TTL in ICMP Time Exceeded payloads.
/// Per RFC, quoted TTL should be 0 or 1 (post-decrement or pre-decrement);
/// values > 1 suggest manipulation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TtlManipInfo {
    /// Samples where quoted TTL was normal (0 or 1)
    pub normal_samples: u64,
    /// Samples where quoted TTL was > 1 (anomalous)
    pub anomalous_samples: u64,
    /// Samples where quoted TTL == sent TTL and sent > 1 (no decrement - transparent proxy)
    pub no_decrement_samples: u64,
    /// Whether manipulation is suspected
    pub suspected: bool,
    /// Confidence score (0.0 - 1.0)
    pub confidence: f64,
    /// Human-readable reason for detection
    pub reason: Option<String>,
    /// Last observed quoted TTL value
    pub last_quoted_ttl: Option<u8>,
    /// Hysteresis counter for clearing suspected state
    #[serde(default)]
    negative_checks: u8,
}

impl TtlManipInfo {
    const MIN_SAMPLES: u64 = 5;
    /// Anomaly rate threshold for detection (30%)
    const ANOMALY_THRESHOLD: f64 = 0.3;
    /// Consecutive normal samples needed to clear detection
    const CLEAR_THRESHOLD: u8 = 10;

    /// Record a quoted TTL sample from a Time Exceeded response
    pub fn record_sample(&mut self, sent_ttl: u8, quoted_ttl: u8) {
        self.last_quoted_ttl = Some(quoted_ttl);

        // Check quoted TTL anomaly (should be 0 or 1 for TimeExceeded)
        if quoted_ttl > 1 {
            self.anomalous_samples += 1;
            self.negative_checks = 0;
        } else {
            self.normal_samples += 1;
            if self.suspected {
                self.negative_checks = self.negative_checks.saturating_add(1);
            }
        }

        // Special case: no decrement (must guard for hop 1)
        // sent_ttl > 1 ensures we don't false-positive on hop 1 pre-decrement
        if quoted_ttl == sent_ttl && sent_ttl > 1 {
            self.no_decrement_samples += 1;
            self.negative_checks = 0;
        }

        // Update detection state
        self.update_detection();
    }

    fn update_detection(&mut self) {
        let total = self.normal_samples + self.anomalous_samples;

        // Clear if enough consecutive normal samples
        if self.negative_checks >= Self::CLEAR_THRESHOLD {
            self.suspected = false;
            self.confidence = 0.0;
            self.reason = None;
            self.negative_checks = 0;
            // Reset counters so historical anomalies don't immediately re-trigger
            self.anomalous_samples = 0;
            self.no_decrement_samples = 0;
            return;
        }

        if total >= Self::MIN_SAMPLES {
            let anomaly_rate = self.anomalous_samples as f64 / total as f64;

            // Trigger if anomaly rate exceeds threshold OR any no-decrement samples
            if anomaly_rate >= Self::ANOMALY_THRESHOLD || self.no_decrement_samples > 0 {
                self.suspected = true;
                self.confidence = if self.no_decrement_samples > 0 {
                    0.9 // High confidence for no-decrement
                } else {
                    0.5 + (anomaly_rate * 0.4).min(0.4) // 0.5-0.9 based on rate
                };
                self.reason = Some(self.build_reason());
            }
        }
    }

    fn build_reason(&self) -> String {
        if self.no_decrement_samples > 0 {
            "TTL not decremented (transparent proxy?)".to_string()
        } else {
            format!("Quoted TTL > 1 in {} samples", self.anomalous_samples)
        }
    }
}

/// ICMP rate limit detection info for a hop.
///
/// Many routers rate-limit ICMP responses (Time Exceeded, Destination Unreachable),
/// which causes misleading packet loss percentages in traceroute output. This struct
/// detects rate limiting by comparing loss at this hop vs downstream hops: if this
/// hop shows high loss but subsequent hops show low loss, the "loss" is likely just
/// ICMP rate limiting, not actual packet drops.
///
/// The `RL?` title flag in the TUI warns users when rate limiting is suspected.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RateLimitInfo {
    /// Whether rate limiting is suspected
    pub suspected: bool,
    /// Confidence level (0.0 - 1.0)
    pub confidence: f64,
    /// Detection reason (human-readable explanation)
    pub reason: Option<String>,
    /// Loss percentage at this hop
    pub hop_loss: f64,
    /// Loss percentage at next responding hop (for comparison)
    pub downstream_loss: Option<f64>,
    /// Consecutive negative detection checks (for hysteresis)
    #[serde(default)]
    pub negative_checks: u8,
}

/// PMTUD (Path MTU Discovery) phase
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum PmtudPhase {
    /// Phase 1: Normal traceroute to find destination TTL
    #[default]
    WaitingForDestination,
    /// Phase 2: Binary search for MTU
    Searching,
    /// PMTUD complete
    Complete,
}

/// PMTUD (Path MTU Discovery) binary search state
///
/// Uses binary search with DF (Don't Fragment) flag to discover the maximum
/// packet size that can reach the destination without fragmentation.
/// RFC 1191 (IPv4), RFC 8201 (IPv6).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PmtudState {
    /// Search floor; only confirmed_size records positive delivery evidence.
    pub min_size: u16,
    /// Upper bound - known to fail or untested
    pub max_size: u16,
    /// Currently testing this size
    pub current_size: u16,
    /// Consecutive successes at current_size (need 2 to confirm)
    pub successes: u8,
    /// Consecutive failures at current_size (need 2 to confirm)
    pub failures: u8,
    /// Largest size confirmed by two destination Echo Replies during this search.
    #[serde(default)]
    pub confirmed_size: Option<u16>,
    /// Confirmed result when complete; None if no size could be confirmed.
    pub discovered_mtu: Option<u16>,
    /// Current phase of PMTUD
    pub phase: PmtudPhase,
}

impl PmtudState {
    /// Create new PMTUD state with appropriate bounds for IPv4 or IPv6
    ///
    /// - IPv4: min=68 (RFC 791)
    /// - IPv6: min=1280 (RFC 8200)
    /// - max=1500 for standard ethernet, 9216 with --jumbo flag
    pub fn new(ipv6: bool, jumbo: bool) -> Self {
        let min = if ipv6 { 1280 } else { 68 };
        let max = if jumbo { 9216 } else { 1500 };
        Self {
            min_size: min,
            max_size: max,
            current_size: max, // Start high, binary search down
            successes: 0,
            failures: 0,
            confirmed_size: None,
            discovered_mtu: None,
            phase: PmtudPhase::WaitingForDestination,
        }
    }

    /// Check if binary search has converged (within 8 bytes)
    pub fn is_converged(&self) -> bool {
        self.max_size.saturating_sub(self.min_size) < 8
    }

    /// Get the next probe size (midpoint of current range)
    pub fn next_probe_size(&self) -> u16 {
        (self.min_size + self.max_size) / 2
    }

    /// Record a successful probe at the current size
    pub fn record_success(&mut self) {
        if self.phase != PmtudPhase::Searching {
            return;
        }
        if self.failures > 0 {
            // Direction change (was failing, now succeeding) - restart count
            self.failures = 0;
            self.successes = 1;
        } else {
            self.successes += 1;
            if self.successes >= 2 {
                // Confirmed working at this size - raise lower bound
                self.min_size = self.current_size;
                self.confirmed_size = Some(self.current_size);
                self.successes = 0;
                self.failures = 0;
                self.advance();
            }
        }
    }

    /// Record a failed probe at the current size (timeout or Frag Needed without MTU)
    pub fn record_failure(&mut self) {
        if self.phase != PmtudPhase::Searching {
            return;
        }
        if self.successes > 0 {
            // Direction change (was succeeding, now failing) - restart count
            self.successes = 0;
            self.failures = 1;
        } else {
            self.failures += 1;
            if self.failures >= 2 {
                // Confirmed failing at this size - lower upper bound
                self.record_local_size_error();
            }
        }
    }

    /// Use a router MTU as an upper bound, then probe that size end to end.
    /// A later router may have a smaller limit (RFC 8201 §3).
    pub fn record_frag_needed(&mut self, reported_mtu: u16) {
        if self.phase != PmtudPhase::Searching {
            return;
        }
        if reported_mtu >= self.current_size || reported_mtu < self.min_size {
            // A non-decreasing hint cannot explain this packet's failure; one
            // below the floor is invalid (RFC 8201 §4) or contradicts a
            // confirmed size. Count the drop instead of trusting the value.
            self.record_failure();
            return;
        }
        self.max_size = reported_mtu;
        self.current_size = reported_mtu;
        self.successes = 0;
        self.failures = 0;
    }

    /// A local EMSGSIZE is definitive for this size, without waiting for retries.
    pub fn record_local_size_error(&mut self) {
        if self.phase != PmtudPhase::Searching {
            return;
        }
        self.max_size = self.max_size.min(self.current_size.saturating_sub(1));
        self.successes = 0;
        self.failures = 0;
        self.advance();
    }

    fn finish(&mut self) {
        self.discovered_mtu = self.confirmed_size.filter(|size| *size <= self.max_size);
        self.phase = PmtudPhase::Complete;
    }

    /// Advance the search, explicitly testing an unconfirmed protocol floor.
    fn advance(&mut self) {
        if self.max_size < self.min_size {
            self.finish();
        } else if self.is_converged() {
            if self.confirmed_size == Some(self.min_size) {
                self.finish();
            } else {
                self.current_size = self.min_size;
            }
        } else {
            self.current_size = self.next_probe_size();
        }
    }

    /// Begin probing after the trace locates the destination.
    pub fn start_search(&mut self) {
        self.phase = PmtudPhase::Searching;
        self.current_size = self.max_size; // Start at max
    }
}

/// A single hop (TTL level) in the path
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hop {
    pub ttl: u8,
    pub sent: u64,
    pub received: u64,
    /// Number of timed-out probes (used for accurate loss calculation)
    #[serde(default)]
    pub timeouts: u64,
    pub responders: HashMap<IpAddr, ResponderStats>,
    /// Responders dropped after `responders` reached [`Hop::MAX_RESPONDERS`].
    /// Hop totals (sent/received/timeouts) still include their replies.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub responders_evicted: u64,
    pub primary: Option<IpAddr>, // most frequently seen responder
    /// Rolling window of recent probe results for hop-level loss sparkline
    /// true = response received, false = timeout
    #[serde(skip)]
    pub recent_results: VecDeque<bool>,
    /// Per-flow path statistics for ECMP detection (Paris/Dublin traceroute)
    /// Maps flow_id (0-255) to per-flow stats
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub flow_paths: HashMap<u8, FlowPathStats>,
    /// NAT detection information for this hop
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat_info: Option<NatInfo>,
    /// Rate limit detection information for this hop
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<RateLimitInfo>,
    /// Route changes (flaps) detected at this hop (single-flow mode only)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub route_changes: Vec<RouteChange>,
    /// Asymmetric routing detection information for this hop
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asymmetry: Option<AsymmetryInfo>,
    /// TTL manipulation detection information for this hop
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_manip: Option<TtlManipInfo>,
    /// Internal: the stable responder flap detection compares against
    /// (separate from `primary` which always reflects true most-frequent)
    #[serde(skip)]
    flap_tracking_primary: Option<IpAddr>,
    /// Internal: last responder and how many consecutive responses it sent
    #[serde(skip)]
    flap_streak: Option<(IpAddr, u64)>,
    /// Internal: responses were already split per-packet when the streak began
    #[serde(skip)]
    flap_streak_per_packet: bool,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl Hop {
    /// Distinct responders kept per hop. Real ECMP fans out to a handful of
    /// addresses; per-packet balancing behind CGNAT or a box answering from
    /// spoofed sources would otherwise add a ~5 KB entry per reply forever.
    pub const MAX_RESPONDERS: usize = 64;
    /// Consecutive responses a new responder needs before it counts as the
    /// stable responder (shorter runs are blips or per-packet balancing)
    const FLAP_CONFIRM_RESPONSES: u64 = 5;
    /// Maximum route changes to store
    const MAX_ROUTE_CHANGES: usize = 50;
    /// Minimum hop responses before classifying per-packet behavior
    const MIN_RESPONSES_FOR_PER_PACKET: u64 = 8;
    /// Minimum responses per flow before using per-flow concentration heuristic
    const MIN_FLOW_RESPONSES_FOR_CLASSIFICATION: u64 = 4;
    /// Flows with enough probes needed to tell which one is the odd one out
    const MIN_FLOWS_FOR_OUTLIERS: usize = 3;
    /// Primary concentration threshold below which behavior looks per-packet
    const PER_PACKET_PRIMARY_RATIO_THRESHOLD: f64 = 0.70;

    pub fn new(ttl: u8) -> Self {
        Self {
            ttl,
            sent: 0,
            received: 0,
            timeouts: 0,
            responders: HashMap::new(),
            responders_evicted: 0,
            primary: None,
            recent_results: VecDeque::with_capacity(RECENT_WINDOW_SIZE),
            flow_paths: HashMap::new(),
            nat_info: None,
            rate_limit: None,
            route_changes: Vec::new(),
            asymmetry: None,
            ttl_manip: None,
            flap_tracking_primary: None,
            flap_streak: None,
            flap_streak_per_packet: false,
        }
    }

    /// Record a probe was sent for this TTL
    pub fn record_sent(&mut self) {
        self.sent += 1;
    }

    /// Record a response from a responder
    #[allow(dead_code, reason = "public library API")]
    pub fn record_response(&mut self, ip: IpAddr, rtt: Duration) {
        self.record_response_with_mpls(ip, rtt, None);
    }

    /// Record a response from a responder with optional MPLS labels and RFC 5837 interface info
    pub fn record_response_with_extensions(
        &mut self,
        ip: IpAddr,
        rtt: Duration,
        mpls_labels: Option<Vec<MplsLabel>>,
        interface_info: Option<Vec<IcmpInterfaceInfo>>,
    ) {
        self.received += 1;

        if self.responders.len() >= Self::MAX_RESPONDERS && !self.responders.contains_key(&ip) {
            self.evict_weakest_responder();
        }
        let stats = self
            .responders
            .entry(ip)
            .or_insert_with(|| ResponderStats::new(ip));
        // Note: We use hop-level loss calculation (Hop::loss_pct), not per-responder.
        // ResponderStats tracks response count for display purposes only.
        stats.record_response(rtt);

        // Store MPLS labels if present (only update if we got labels)
        if mpls_labels.is_some() {
            stats.mpls_labels = mpls_labels;
        }
        // Store RFC 5837 interface info if present
        if interface_info.is_some() {
            stats.interface_info = interface_info;
        }

        // Track in hop-level sparkline
        self.recent_results.push_back(true);
        if self.recent_results.len() > RECENT_WINDOW_SIZE {
            self.recent_results.pop_front();
        }

        self.update_primary();
    }

    /// Record a response from a responder with optional MPLS labels
    pub fn record_response_with_mpls(
        &mut self,
        ip: IpAddr,
        rtt: Duration,
        mpls_labels: Option<Vec<MplsLabel>>,
    ) {
        self.record_response_with_extensions(ip, rtt, mpls_labels, None);
    }

    /// Record a response and detect route changes (single-flow mode only)
    ///
    /// This is the same as `record_response_with_mpls` but also tracks when
    /// the primary responder changes, indicating route instability.
    ///
    /// A responder becomes the stable `flap_tracking_primary` only after
    /// `FLAP_CONFIRM_RESPONSES` consecutive responses, so blips and per-packet
    /// alternation never qualify. A change is recorded only if the hop's
    /// responses were not already split per-packet (no responder above
    /// `PER_PACKET_PRIMARY_RATIO_THRESHOLD`) when the new streak began; that is
    /// the per-packet ECMP (`E`) test, without its minimum sample. `self.primary`
    /// stays the true most-frequent responder for UI/export.
    pub fn record_response_detecting_flaps(
        &mut self,
        ip: IpAddr,
        rtt: Duration,
        mpls_labels: Option<Vec<MplsLabel>>,
    ) {
        self.record_response_detecting_flaps_with_extensions(ip, rtt, mpls_labels, None);
    }

    /// Record a response and detect route changes with optional ICMP extensions
    pub fn record_response_detecting_flaps_with_extensions(
        &mut self,
        ip: IpAddr,
        rtt: Duration,
        mpls_labels: Option<Vec<MplsLabel>>,
        interface_info: Option<Vec<IcmpInterfaceInfo>>,
    ) {
        let streak = match self.flap_streak {
            Some((last, n)) if last == ip => n + 1,
            _ => {
                // Judge per-packet splitting on the history before this streak,
                // so a genuine change is not mistaken for balancing by its own
                // responses.
                self.flap_streak_per_packet = self
                    .hop_primary_ratio()
                    .is_some_and(|r| r < Self::PER_PACKET_PRIMARY_RATIO_THRESHOLD);
                1
            }
        };
        self.flap_streak = Some((ip, streak));
        self.record_response_with_extensions(ip, rtt, mpls_labels, interface_info);

        if streak < Self::FLAP_CONFIRM_RESPONSES || self.flap_tracking_primary == Some(ip) {
            return;
        }
        let old = self.flap_tracking_primary.replace(ip);
        if let Some(old) = old
            && !self.flap_streak_per_packet
        {
            self.route_changes.push(RouteChange {
                from_ip: old,
                to_ip: ip,
                at_seq: self.received,
            });
            // Cap history size
            if self.route_changes.len() > Self::MAX_ROUTE_CHANGES {
                self.route_changes.remove(0);
            }
        }
    }

    /// Record a timeout - updates hop-level stats only
    ///
    /// Timeouts are tracked in `recent_results` for hop-level loss visualization.
    /// Per-responder sparklines only show RTT for actual responses, not timeouts,
    /// to avoid ECMP distortion (we can't know which responder "timed out").
    /// Hop-level loss percentage (`loss_pct()`) uses completed probes only.
    pub fn record_timeout(&mut self) {
        self.timeouts += 1;

        // Track in hop-level sparkline (false = timeout/loss)
        self.recent_results.push_back(false);
        if self.recent_results.len() > RECENT_WINDOW_SIZE {
            self.recent_results.pop_front();
        }
    }

    /// Drop the responder with the fewest replies, never the primary or the
    /// flap-tracking primary. Evicting the weakest (not the least recent)
    /// means one-off sources churn through a single slot instead of pushing
    /// out real ECMP paths. Loss and the primary's RTT are hop-level or
    /// primary-only, so they are unchanged; flows forget the address too, so
    /// their counts stay within the same bound.
    fn evict_weakest_responder(&mut self) {
        let keep = [self.primary, self.flap_tracking_primary];
        let Some(ip) = self
            .responders
            .iter()
            .filter(|(ip, _)| !keep.contains(&Some(**ip)))
            .min_by_key(|(_, s)| s.received)
            .map(|(ip, _)| *ip)
        else {
            return;
        };
        self.responders.remove(&ip);
        self.responders_evicted += 1;
        for flow in self.flow_paths.values_mut() {
            if flow.responder_counts.remove(&ip).is_some() && flow.primary_responder == Some(ip) {
                flow.update_primary();
            }
        }
    }

    /// Update primary responder based on response count
    ///
    /// Simple max: primary is always the responder with the most responses.
    /// For flap detection with hysteresis, see `record_response_detecting_flaps()`.
    pub fn update_primary(&mut self) {
        self.primary = self
            .responders
            .iter()
            .max_by_key(|(_, s)| s.received)
            .map(|(ip, _)| *ip);
    }

    /// Get primary responder stats
    pub fn primary_stats(&self) -> Option<&ResponderStats> {
        self.primary.and_then(|ip| self.responders.get(&ip))
    }

    /// Loss percentage for this hop (based on completed probes only)
    ///
    /// Uses `timeouts / (received + timeouts)` to avoid counting in-flight
    /// probes as losses, which would cause "pulsing" in the UI.
    pub fn loss_pct(&self) -> f64 {
        let completed = self.received + self.timeouts;
        if completed == 0 {
            0.0
        } else {
            (self.timeouts as f64 / completed as f64) * 100.0
        }
    }

    /// Record a probe was sent on a specific flow
    pub fn record_flow_sent(&mut self, flow_id: u8) {
        self.flow_paths.entry(flow_id).or_default().record_sent();
    }

    /// Record a response from a responder on a specific flow
    pub fn record_flow_response(&mut self, flow_id: u8, responder: IpAddr, rtt: Duration) {
        // Update flow-specific stats
        self.flow_paths
            .entry(flow_id)
            .or_default()
            .record_response(responder, rtt);
        // Hop-level stats are recorded separately by `record_response`.
    }

    /// Record a timeout on a specific flow
    pub fn record_flow_timeout(&mut self, flow_id: u8) {
        self.flow_paths.entry(flow_id).or_default().record_timeout();
    }

    /// Flows clearly lossier or slower than the hop's other flows combined, in
    /// flow order. Empty unless at least three flows have enough probes.
    pub fn flow_outliers(&self) -> Vec<FlowOutlier> {
        let mut flows: Vec<_> = self
            .flow_paths
            .iter()
            .filter(|(_, f)| f.completed() >= FlowPathStats::OUTLIER_MIN_COMPLETED)
            .collect();
        if flows.len() < Self::MIN_FLOWS_FOR_OUTLIERS {
            return Vec::new();
        }
        flows.sort_by_key(|(id, _)| **id);
        flows
            .iter()
            .map(|&(&flow_id, flow)| {
                let others = || {
                    flows
                        .iter()
                        .filter(move |(id, _)| **id != flow_id)
                        .map(|(_, f)| *f)
                };
                FlowOutlier {
                    flow_id,
                    lossy: flow.is_lossier_than(others()),
                    slow: flow.is_slower_than(others()),
                }
            })
            .filter(|o| o.lossy || o.slow)
            .collect()
    }

    fn unique_flow_primary_count(&self) -> usize {
        self.flow_paths
            .values()
            .filter_map(|fp| fp.primary_responder)
            .collect::<HashSet<_>>()
            .len()
    }

    fn flow_primary_ratio(flow: &FlowPathStats) -> Option<f64> {
        if flow.received == 0 {
            return None;
        }
        let primary = flow.responder_counts.values().copied().max().unwrap_or(0);
        Some(primary as f64 / flow.received as f64)
    }

    fn hop_primary_ratio(&self) -> Option<f64> {
        if self.received == 0 {
            return None;
        }
        let primary_count = self
            .primary
            .and_then(|ip| self.responders.get(&ip))
            .map(|s| s.received)?;
        Some(primary_count as f64 / self.received as f64)
    }

    /// Classify ECMP behavior for this hop.
    pub fn ecmp_kind(&self) -> EcmpKind {
        let unique_flow_primaries = self.unique_flow_primary_count();
        let has_multiple_responders = self.responders.len() > 1;

        // Multi-flow heuristic:
        // - High per-flow primary concentration + different flow primaries => per-flow ECMP
        // - Low per-flow primary concentration across flows => per-packet load balancing
        let sampled_flows: Vec<_> = self
            .flow_paths
            .values()
            .filter(|fp| fp.received >= Self::MIN_FLOW_RESPONSES_FOR_CLASSIFICATION)
            .collect();
        if sampled_flows.len() >= 2 {
            let avg_primary_ratio = sampled_flows
                .iter()
                .filter_map(|fp| Self::flow_primary_ratio(fp))
                .sum::<f64>()
                / sampled_flows.len() as f64;

            if has_multiple_responders
                && avg_primary_ratio < Self::PER_PACKET_PRIMARY_RATIO_THRESHOLD
            {
                return EcmpKind::PerPacket;
            }
            if unique_flow_primaries > 1 {
                return EcmpKind::PerFlow;
            }
        }

        // Effective single-flow heuristic (includes ICMP mode):
        // if one hop receives many responses split across multiple responders with
        // no dominant primary, treat as per-packet ECMP.
        if has_multiple_responders
            && self.received >= Self::MIN_RESPONSES_FOR_PER_PACKET
            && self
                .hop_primary_ratio()
                .is_some_and(|ratio| ratio < Self::PER_PACKET_PRIMARY_RATIO_THRESHOLD)
        {
            return EcmpKind::PerPacket;
        }

        if unique_flow_primaries > 1 {
            return EcmpKind::PerFlow;
        }

        EcmpKind::None
    }

    /// Check if ECMP is detected.
    pub fn has_ecmp(&self) -> bool {
        self.ecmp_kind() != EcmpKind::None
    }

    /// Get list of (flow_id, primary_responder) pairs for ECMP display
    /// Only includes flows with a primary responder
    pub fn ecmp_paths(&self) -> Vec<(u8, IpAddr)> {
        let mut paths: Vec<_> = self
            .flow_paths
            .iter()
            .filter_map(|(&flow_id, fp)| fp.primary_responder.map(|ip| (flow_id, ip)))
            .collect();
        paths.sort_by_key(|(flow_id, _)| *flow_id);
        paths
    }

    /// Get number of unique paths detected (unique responders across flows)
    pub fn path_count(&self) -> usize {
        let flow_primary_count = self.unique_flow_primary_count();
        match self.ecmp_kind() {
            EcmpKind::PerPacket => self
                .responders
                .len()
                .max(flow_primary_count)
                .max(if self.primary.is_some() { 1 } else { 0 }),
            EcmpKind::PerFlow | EcmpKind::None => {
                flow_primary_count.max(if self.primary.is_some() { 1 } else { 0 })
            }
        }
    }

    /// Record a NAT detection result for this hop
    ///
    /// Compares the original source port (from the sent probe) with the
    /// returned source port (from the ICMP error payload). A mismatch
    /// indicates NAT is rewriting ports.
    pub fn record_nat_check(&mut self, original: Option<u16>, returned: Option<u16>) {
        match (original, returned) {
            (Some(orig), Some(ret)) => {
                let nat_info = self.nat_info.get_or_insert_with(NatInfo::default);
                if orig == ret {
                    nat_info.record_match();
                } else {
                    nat_info.record_rewrite(orig, ret);
                }
            }
            _ => {
                // ICMP probe or missing port info - no NAT check possible
            }
        }
    }

    /// Check if NAT is detected at this hop
    pub fn has_nat(&self) -> bool {
        self.nat_info.as_ref().is_some_and(|n| n.has_nat())
    }

    /// Record a response TTL for asymmetric routing detection
    ///
    /// Compares the return hops (estimated from response TTL) against
    /// forward hops (this hop's TTL) to detect asymmetric routing.
    pub fn record_response_ttl(&mut self, response_ttl: u8, ipv6: bool) {
        let asymmetry = self.asymmetry.get_or_insert_with(AsymmetryInfo::default);
        asymmetry.record_response(self.ttl, response_ttl, ipv6);
    }

    /// Check if asymmetric routing is suspected at this hop
    pub fn has_asymmetry(&self) -> bool {
        self.asymmetry.as_ref().is_some_and(|a| a.suspected)
    }

    /// Record a TTL manipulation check from TimeExceeded response
    ///
    /// The quoted_ttl is the TTL from the quoted IP header in the ICMP error.
    /// For Time Exceeded, this should be 0 or 1 per RFC; values > 1 suggest manipulation.
    pub fn record_ttl_manip_check(&mut self, quoted_ttl: u8) {
        let info = self.ttl_manip.get_or_insert_with(TtlManipInfo::default);
        info.record_sample(self.ttl, quoted_ttl);
    }

    /// Returns true if TTL manipulation is suspected at this hop
    pub fn has_ttl_manip(&self) -> bool {
        self.ttl_manip.as_ref().is_some_and(|t| t.suspected)
    }
}

/// Target being traced
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Target {
    pub original: String,
    pub resolved: IpAddr,
    pub hostname: Option<String>,
    /// Other hostnames that resolved to the same IP (for deduping)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
}

impl Target {
    pub fn new(original: String, resolved: IpAddr) -> Self {
        Self {
            original,
            resolved,
            hostname: None,
            aliases: Vec::new(),
        }
    }

    /// Display name: "hostname (+N more)" if aliases exist
    pub fn display_name(&self) -> String {
        if self.aliases.is_empty() {
            self.original.clone()
        } else {
            format!("{} (+{} more)", self.original, self.aliases.len())
        }
    }
}

/// A complete tracing session
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub target: Target,
    pub started_at: Timestamp,
    /// Monotonic start time for offset calculations (avoids clock jumps)
    #[serde(skip)]
    pub started_instant: Option<std::time::Instant>,
    pub hops: Vec<Hop>,
    pub config: Config,
    pub complete: bool,       // destination reached?
    pub dest_ttl: Option<u8>, // TTL at which destination was reached (actual hop count)
    pub total_sent: u64,      // total completed probes (response or timeout) across all hops
    #[serde(skip)]
    pub paused: bool, // pause probing (TUI only)
    /// PMTUD state (only present when --pmtud is enabled)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pmtud: Option<PmtudState>,
    /// Source IP used for probes (for display in TUI)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<IpAddr>,
    /// Default gateway IP (for display in TUI)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<IpAddr>,
    /// Recorded probe events for animated replay
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<ProbeEvent>,
    /// Oldest events discarded once `events` reached [`Session::MAX_EVENT_LOG`];
    /// a non-zero value means `events` starts mid-run.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub dropped_events: u64,
    /// Runtime recording policy. Headless modes without an event consumer turn
    /// this off; saved sessions retain the normal replay-compatible default.
    #[serde(skip, default = "default_event_recording")]
    pub record_events: bool,
    /// Bumped every time a [`SessionLock`] write guard is released, so the TUI
    /// can skip snapshot+draw on ticks where nothing changed. Not serialized.
    #[serde(skip)]
    pub render_generation: u64,
    /// Probe rounds the engine has sent, compared with `config.count` for `-c`
    /// progress. A stats reset keeps it: the engine does not start over.
    #[serde(skip)]
    pub rounds_completed: u64,
    /// When the engine finished sending the latest round.
    #[serde(skip)]
    pub last_round_at: Option<std::time::Instant>,
}

fn default_event_recording() -> bool {
    true
}

/// `RwLock<Session>` whose write guard bumps [`Session::render_generation`]
/// on release, so every mutation path — hop stats, enrichment, PMTUD, pause —
/// marks the TUI dirty without each writer having to remember to.
pub struct SessionLock(RwLock<Session>);

impl SessionLock {
    pub fn new(session: Session) -> Self {
        Self(RwLock::new(session))
    }

    pub fn read(&self) -> RwLockReadGuard<'_, Session> {
        self.0.read()
    }

    pub fn write(&self) -> SessionWriteGuard<'_> {
        SessionWriteGuard(self.0.write())
    }
}

/// Write guard for [`SessionLock`]; bumps `render_generation` when dropped.
pub struct SessionWriteGuard<'a>(RwLockWriteGuard<'a, Session>);

impl Deref for SessionWriteGuard<'_> {
    type Target = Session;
    fn deref(&self) -> &Session {
        &self.0
    }
}

impl DerefMut for SessionWriteGuard<'_> {
    fn deref_mut(&mut self) -> &mut Session {
        &mut self.0
    }
}

impl Drop for SessionWriteGuard<'_> {
    fn drop(&mut self) {
        self.0.render_generation = self.0.render_generation.wrapping_add(1);
    }
}

impl Session {
    /// Probe events kept for replay/export. A live TUI records ~30 events/s
    /// on a 30-hop path, so this is about an hour (~5 MB) of the newest
    /// history; JSON streams drain it every tick and never get close.
    pub const MAX_EVENT_LOG: usize = 100_000;

    pub fn new(target: Target, config: Config) -> Self {
        let max_ttl = config.max_ttl;
        let mut hops = Vec::with_capacity(max_ttl as usize);
        for ttl in 1..=max_ttl {
            hops.push(Hop::new(ttl));
        }

        // Initialize PMTUD state if enabled
        let pmtud = if config.pmtud {
            Some(PmtudState::new(target.resolved.is_ipv6(), config.jumbo))
        } else {
            None
        };

        Self {
            target,
            started_at: Timestamp::now(),
            started_instant: Some(std::time::Instant::now()),
            hops,
            config,
            complete: false,
            dest_ttl: None,
            total_sent: 0,
            paused: false,
            pmtud,
            source_ip: None,
            gateway: None,
            events: Vec::new(),
            dropped_events: 0,
            record_events: true,
            render_generation: 0,
            rounds_completed: 0,
            last_round_at: None,
        }
    }

    /// Get hop by TTL (1-indexed)
    pub fn hop(&self, ttl: u8) -> Option<&Hop> {
        if ttl == 0 || ttl as usize > self.hops.len() {
            None
        } else {
            Some(&self.hops[ttl as usize - 1])
        }
    }

    /// Get mutable hop by TTL (1-indexed)
    pub fn hop_mut(&mut self, ttl: u8) -> Option<&mut Hop> {
        if ttl == 0 || ttl as usize > self.hops.len() {
            None
        } else {
            Some(&mut self.hops[ttl as usize - 1])
        }
    }

    /// Apply a recorded replay event to this session.
    ///
    /// This is used by the TUI replay engine and tests to ensure replay
    /// behavior stays consistent with runtime event application.
    pub fn apply_replay_event(&mut self, event: &ProbeEvent) {
        let target_ip = self.target.resolved;
        let single_flow = self.config.flows == 1;

        if let Some(hop) = self.hop_mut(event.ttl) {
            match &event.outcome {
                ProbeOutcome::Reply { addr, rtt_us } => {
                    hop.record_sent();
                    let rtt = Duration::from_micros(*rtt_us);
                    if single_flow {
                        hop.record_response_detecting_flaps(*addr, rtt, None);
                    } else {
                        hop.record_response_with_mpls(*addr, rtt, None);
                    }
                    hop.record_flow_response(event.flow_id, *addr, rtt);

                    if *addr == target_ip {
                        self.complete = true;
                        if self.dest_ttl.is_none_or(|d| event.ttl < d) {
                            self.dest_ttl = Some(event.ttl);
                        }
                    }
                    self.total_sent += 1;
                }
                ProbeOutcome::Timeout => {
                    hop.record_sent();
                    hop.record_timeout();
                    hop.record_flow_timeout(event.flow_id);
                    self.total_sent += 1;
                }
                // The live run counted this probe's timeout and ignored the
                // late reply (its RTT is unknown), so replay does the same.
                ProbeOutcome::LateReply { .. } => {}
            }
        }
    }

    /// Fill in missing per-responder enrichment (hostname, ASN, geo, IX, ICMP
    /// extensions) from the same hop/responder in `src`. Used by animated
    /// replay, whose events don't carry enrichment.
    pub fn copy_enrichment_from(&mut self, src: &Session) {
        for (hop, src_hop) in self.hops.iter_mut().zip(&src.hops) {
            for (ip, stats) in &mut hop.responders {
                let Some(s) = src_hop.responders.get(ip) else {
                    continue;
                };
                if stats.hostname.is_none() {
                    stats.hostname.clone_from(&s.hostname);
                }
                if stats.asn.is_none() {
                    stats.asn.clone_from(&s.asn);
                }
                if stats.geo.is_none() {
                    stats.geo.clone_from(&s.geo);
                }
                if stats.ix.is_none() {
                    stats.ix.clone_from(&s.ix);
                }
                if stats.mpls_labels.is_none() {
                    stats.mpls_labels.clone_from(&s.mpls_labels);
                }
                if stats.interface_info.is_none() {
                    stats.interface_info.clone_from(&s.interface_info);
                }
            }
        }
    }

    /// Note that the engine has sent a full round of probes.
    pub fn record_round(&mut self) {
        self.rounds_completed += 1;
        self.last_round_at = Some(std::time::Instant::now());
    }

    /// Reset all statistics while keeping the session structure
    pub fn reset_stats(&mut self) {
        self.total_sent = 0;
        self.complete = false;
        self.dest_ttl = None;
        self.started_at = Timestamp::now();
        self.started_instant = Some(std::time::Instant::now());

        // Reset PMTUD state if enabled
        if self.pmtud.is_some() {
            self.pmtud = Some(PmtudState::new(
                self.target.resolved.is_ipv6(),
                self.config.jumbo,
            ));
        }

        // Clear recorded events
        self.events.clear();
        self.dropped_events = 0;

        for hop in &mut self.hops {
            hop.sent = 0;
            hop.received = 0;
            hop.timeouts = 0;
            hop.responders.clear();
            hop.responders_evicted = 0;
            hop.primary = None;
            hop.recent_results.clear();
            hop.flow_paths.clear();
            hop.nat_info = None;
            hop.rate_limit = None;
            hop.route_changes.clear();
            hop.asymmetry = None;
            hop.ttl_manip = None;
            hop.flap_tracking_primary = None;
            hop.flap_streak = None;
            hop.flap_streak_per_packet = false;
        }
    }

    /// Check if NAT is detected at any hop
    pub fn has_nat(&self) -> bool {
        self.hops.iter().any(|h| h.has_nat())
    }

    /// Clone session data for TUI rendering, excluding events (which can be large).
    /// The events vec is only used for replay export, never during TUI rendering.
    pub fn snapshot_for_render(&self) -> Self {
        Self {
            target: self.target.clone(),
            started_at: self.started_at,
            started_instant: self.started_instant,
            hops: self.hops.clone(),
            config: self.config.clone(),
            complete: self.complete,
            dest_ttl: self.dest_ttl,
            total_sent: self.total_sent,
            paused: self.paused,
            pmtud: self.pmtud.clone(),
            source_ip: self.source_ip,
            gateway: self.gateway,
            events: Vec::new(),
            dropped_events: self.dropped_events,
            record_events: self.record_events,
            render_generation: self.render_generation,
            rounds_completed: self.rounds_completed,
            last_round_at: self.last_round_at,
        }
    }

    /// Enable recording only when events have a consumer. Disabling recording
    /// releases any previously allocated history without changing hop statistics.
    pub fn set_event_recording(&mut self, enabled: bool) {
        self.record_events = enabled;
        if !enabled {
            self.events = Vec::new();
        }
    }

    /// Record a probe event for animated replay or streaming output.
    pub fn record_event(&mut self, event: ProbeEvent) {
        if !self.record_events {
            return;
        }
        if self.events.len() >= Self::MAX_EVENT_LOG {
            // Drop the oldest quarter at once so the shift is amortized O(1).
            let n = Self::MAX_EVENT_LOG / 4;
            self.events.drain(..n);
            self.dropped_events += n as u64;
        }
        self.events.push(event);
    }

    /// Whether a probe sent at `sent_at` went out before the last stats reset.
    /// Its reply or timeout belongs to the cleared stats, so counting it would
    /// credit the fresh ones with a probe they never sent.
    // ponytail: a reset landing inside the send syscall (after `sent_at`, before
    // `record_sent`) leaves that one probe sent with no outcome; skip
    // `record_sent` for such probes too if it ever shows up.
    pub fn predates_reset(&self, sent_at: std::time::Instant) -> bool {
        self.started_instant.is_some_and(|start| sent_at < start)
    }

    /// Get monotonic offset in milliseconds since session start.
    /// Uses Instant for monotonic timing (avoids clock jumps).
    /// Falls back to the wall clock for deserialized sessions (where started_instant is None).
    pub fn offset_ms(&self) -> u64 {
        if let Some(instant) = self.started_instant {
            instant.elapsed().as_millis() as u64
        } else {
            // Fallback for deserialized sessions
            Timestamp::now()
                .duration_since(self.started_at)
                .as_millis()
                .unsigned_abs() as u64
        }
    }
}

/// Serde helper for Duration
mod duration_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::time::Duration;

    pub fn serialize<S>(duration: &Duration, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        (duration.as_micros() as u64).serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Duration, D::Error>
    where
        D: Deserializer<'de>,
    {
        let micros = u64::deserialize(deserializer)?;
        Ok(Duration::from_micros(micros))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_recording_keeps_history_allocation_constant_during_long_runs() {
        let mut session = Session::new(
            Target::new("example.test".into(), "192.0.2.1".parse().unwrap()),
            Config::default(),
        );
        let event = ProbeEvent {
            offset_ms: 0,
            ttl: 1,
            seq: 0,
            flow_id: 0,
            outcome: ProbeOutcome::Timeout,
        };
        session.record_event(event.clone());
        assert_eq!(session.events.len(), 1);
        session.set_event_recording(false);
        for _ in 0..1_000_000 {
            let hop = session.hop_mut(1).unwrap();
            hop.record_sent();
            hop.record_timeout();
            session.record_event(event.clone());
        }
        assert_eq!(session.events.capacity(), 0);
        assert_eq!(session.hop(1).unwrap().timeouts, 1_000_000);
        session.reset_stats();
        session.record_event(event);
        assert!(
            session.events.is_empty(),
            "reset must preserve the recording policy"
        );
    }

    #[test]
    fn live_event_log_keeps_the_newest_events_and_counts_the_rest() {
        let mut session = Session::new(
            Target::new("example.test".into(), "192.0.2.1".parse().unwrap()),
            Config::default(),
        );
        let total = 3 * Session::MAX_EVENT_LOG as u64;
        for offset_ms in 0..total {
            session.record_event(ProbeEvent {
                offset_ms,
                ttl: 1,
                seq: 0,
                flow_id: 0,
                outcome: ProbeOutcome::Timeout,
            });
        }
        assert!(session.events.len() <= Session::MAX_EVENT_LOG);
        assert_eq!(session.dropped_events + session.events.len() as u64, total);
        assert_eq!(session.events.last().unwrap().offset_ms, total - 1);
        assert_eq!(
            session.events[0].offset_ms, session.dropped_events,
            "only the oldest events are dropped, in order"
        );

        let json = serde_json::to_value(&session).unwrap();
        assert_eq!(json["dropped_events"], session.dropped_events);
        assert_eq!(
            session.snapshot_for_render().dropped_events,
            session.dropped_events
        );
        session.reset_stats();
        assert_eq!(session.dropped_events, 0);
        assert!(
            serde_json::to_value(&session)
                .unwrap()
                .get("dropped_events")
                .is_none()
        );
    }

    #[test]
    fn recording_policy_is_runtime_only_and_legacy_sessions_record_by_default() {
        let mut session = Session::new(
            Target::new("example.test".into(), "192.0.2.1".parse().unwrap()),
            Config::default(),
        );
        session.set_event_recording(false);
        assert!(!session.snapshot_for_render().record_events);
        let json = serde_json::to_string(&session).unwrap();
        assert!(!json.contains("record_events"));
        let restored: Session = serde_json::from_str(&json).unwrap();
        assert!(restored.record_events);
        session.set_event_recording(true);
        session.record_event(ProbeEvent {
            offset_ms: 0,
            ttl: 1,
            seq: 0,
            flow_id: 0,
            outcome: ProbeOutcome::Timeout,
        });
        assert_eq!(session.events.len(), 1);
    }

    #[test]
    fn test_responder_stats_initial_state() {
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 1));
        let stats = ResponderStats::new(ip);

        assert_eq!(stats.ip, ip);
        assert_eq!(stats.sent, 0);
        assert_eq!(stats.received, 0);
        assert_eq!(stats.min_rtt, Duration::MAX);
        assert_eq!(stats.max_rtt, Duration::ZERO);
        assert_eq!(stats.mean_rtt, 0.0);
        assert_eq!(stats.jitter_avg, 0.0);
        assert_eq!(stats.jitter_max, 0.0);
    }

    #[test]
    fn test_responder_stats_single_sample() {
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));
        let mut stats = ResponderStats::new(ip);

        let rtt = Duration::from_millis(10);
        stats.record_response(rtt);

        assert_eq!(stats.received, 1);
        assert_eq!(stats.min_rtt, rtt);
        assert_eq!(stats.max_rtt, rtt);
        assert_eq!(stats.avg_rtt(), rtt);
        assert_eq!(stats.stddev(), Duration::ZERO); // stddev needs 2+ samples
    }

    #[test]
    fn test_responder_stats_welford_algorithm() {
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1));
        let mut stats = ResponderStats::new(ip);

        // Add known samples: 10, 20, 30 ms
        // Mean = 20ms, Variance = 66.67, StdDev = ~8.16ms
        stats.record_response(Duration::from_millis(10));
        stats.record_response(Duration::from_millis(20));
        stats.record_response(Duration::from_millis(30));

        assert_eq!(stats.received, 3);
        assert_eq!(stats.min_rtt, Duration::from_millis(10));
        assert_eq!(stats.max_rtt, Duration::from_millis(30));

        // Check mean (allow small floating point tolerance)
        let avg_ms = stats.avg_rtt().as_millis();
        assert_eq!(avg_ms, 20);

        // Check stddev (population stddev of 10,20,30 is ~8.16ms)
        let stddev_ms = stats.stddev().as_micros();
        assert!(stddev_ms > 8000 && stddev_ms < 8500);
    }

    #[test]
    fn test_responder_stats_jitter() {
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1));
        let mut stats = ResponderStats::new(ip);

        // First sample - no jitter yet
        stats.record_response(Duration::from_millis(10));
        assert_eq!(stats.jitter(), Duration::ZERO);
        assert_eq!(stats.jitter_avg(), Duration::ZERO);
        assert_eq!(stats.jitter_max(), Duration::ZERO);

        // Second sample with large jump - jitter increases
        stats.record_response(Duration::from_millis(50));
        assert!(stats.jitter() > Duration::ZERO);
        assert!(stats.jitter_avg() > Duration::ZERO);
        assert!(stats.jitter_max() > Duration::ZERO);

        // First jitter sample: |50-10| = 40ms
        assert_eq!(stats.jitter_max(), Duration::from_millis(40));
        assert_eq!(stats.jitter_avg(), Duration::from_millis(40)); // Only one jitter sample

        // Jitter should be smoothed (RFC 3550: j = j + (|d| - j) / 16)
        let jitter_after_2 = stats.jitter();
        let max_jitter_after_2 = stats.jitter_max();

        // Add more stable samples
        for _ in 0..10 {
            stats.record_response(Duration::from_millis(50));
        }

        // Smoothed jitter should decrease with stable samples
        assert!(stats.jitter() < jitter_after_2);
        // Max jitter should remain at 40ms (largest jump was first)
        assert_eq!(stats.jitter_max(), max_jitter_after_2);
        // Average jitter should decrease with stable samples
        assert!(stats.jitter_avg() < Duration::from_millis(40));
    }

    #[test]
    fn test_hop_loss_calculation() {
        let mut hop = Hop::new(5);

        // No completed probes = 0% loss (in-flight probes don't count as loss)
        assert_eq!(hop.loss_pct(), 0.0);

        // Record 10 sends (still no completed probes)
        for _ in 0..10 {
            hop.record_sent();
        }

        // No completed probes yet = 0% loss (avoids UI "pulsing")
        assert_eq!(hop.loss_pct(), 0.0);

        // 7 responses, 3 timeouts = 30% loss (3/10)
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 1));
        for _ in 0..7 {
            hop.record_response(ip, Duration::from_millis(10));
        }
        for _ in 0..3 {
            hop.record_timeout();
        }
        assert!((hop.loss_pct() - 30.0).abs() < 0.01);

        // 100% loss case
        let mut hop2 = Hop::new(6);
        for _ in 0..5 {
            hop2.record_sent();
            hop2.record_timeout();
        }
        assert_eq!(hop2.loss_pct(), 100.0);
    }

    #[test]
    fn test_hop_ecmp_multiple_responders() {
        let mut hop = Hop::new(3);
        let ip1 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2));

        // Send 10 probes
        for _ in 0..10 {
            hop.record_sent();
        }

        // ip1 responds 6 times, ip2 responds 4 times
        for _ in 0..6 {
            hop.record_response(ip1, Duration::from_millis(10));
        }
        for _ in 0..4 {
            hop.record_response(ip2, Duration::from_millis(15));
        }

        // Total hop loss: 0% (all 10 probes got responses)
        assert_eq!(hop.loss_pct(), 0.0);

        // Should have 2 responders
        assert_eq!(hop.responders.len(), 2);

        // Primary should be ip1 (more responses)
        assert_eq!(hop.primary, Some(ip1));

        // Primary stats should be for ip1
        let primary = hop.primary_stats().unwrap();
        assert_eq!(primary.ip, ip1);
        assert_eq!(primary.received, 6);
    }

    #[test]
    fn responder_map_stays_bounded_without_changing_hop_stats() {
        let ip = |n: u32| IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + n));
        let (main, alt) = (ip(1), ip(2));
        let one_offs = 10 * Hop::MAX_RESPONDERS as u32;
        let mut hop = Hop::new(5);
        // Two real per-packet paths (flow 0), a stream of one-off sources
        // (flow 1), and some timeouts.
        for n in 0..one_offs {
            for (flow, addr) in [(0, main), (0, main), (0, alt), (1, ip(1000 + n))] {
                hop.record_sent();
                hop.record_flow_sent(flow);
                hop.record_response_detecting_flaps(addr, Duration::from_millis(10), None);
                hop.record_flow_response(flow, addr, Duration::from_millis(10));
            }
            hop.record_sent();
            hop.record_timeout();
        }

        assert_eq!(hop.responders.len(), Hop::MAX_RESPONDERS);
        assert_eq!(
            hop.responders_evicted,
            u64::from(one_offs) + 2 - Hop::MAX_RESPONDERS as u64
        );
        assert!(hop.responders.contains_key(&alt), "real paths survive");
        assert_eq!(hop.primary, Some(main));
        assert_eq!(
            hop.primary_stats().unwrap().received,
            2 * u64::from(one_offs)
        );
        assert_eq!(hop.received, 4 * u64::from(one_offs));
        assert_eq!(hop.loss_pct(), 20.0);
        assert!(hop.route_changes.is_empty(), "evictions are not flaps");
        let flow_ips: usize = hop
            .flow_paths
            .values()
            .map(|f| f.responder_counts.len())
            .sum();
        assert!(flow_ips <= Hop::MAX_RESPONDERS);
        // Primary share is 50%: still per-packet balancing.
        assert_eq!(hop.ecmp_kind(), EcmpKind::PerPacket);

        let json = serde_json::to_value(&hop).unwrap();
        assert_eq!(json["responders_evicted"], hop.responders_evicted);
        assert!(
            serde_json::to_value(Hop::new(1))
                .unwrap()
                .get("responders_evicted")
                .is_none()
        );
    }

    #[test]
    fn test_hop_timeout_does_not_inflate_responder_loss() {
        let mut hop = Hop::new(5);
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 1));

        // Send 10, receive 5, timeout 5
        for _ in 0..10 {
            hop.record_sent();
        }
        for _ in 0..5 {
            hop.record_response(ip, Duration::from_millis(10));
        }
        for _ in 0..5 {
            hop.record_timeout();
        }

        // Hop-level loss should be 50%
        assert_eq!(hop.loss_pct(), 50.0);

        // Responder stats should only count actual responses
        let stats = hop.responders.get(&ip).unwrap();
        assert_eq!(stats.received, 5);
    }

    #[test]
    fn test_session_hop_access() {
        let target = Target::new(
            "example.com".to_string(),
            IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34)),
        );
        let config = Config::default();
        let session = Session::new(target, config);

        // TTL 0 should be None
        assert!(session.hop(0).is_none());

        // TTL 1-30 should exist
        assert!(session.hop(1).is_some());
        assert_eq!(session.hop(1).unwrap().ttl, 1);
        assert!(session.hop(30).is_some());
        assert_eq!(session.hop(30).unwrap().ttl, 30);

        // TTL 31 should be None (default max_ttl is 30)
        assert!(session.hop(31).is_none());
    }

    #[test]
    fn test_session_serialization_roundtrip() {
        let target = Target::new(
            "test.com".to_string(),
            IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4)),
        );
        let config = Config::default();
        let mut session = Session::new(target, config);

        // Add some data
        if let Some(hop) = session.hop_mut(1) {
            hop.record_sent();
            hop.record_response(
                IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 1)),
                Duration::from_millis(5),
            );
        }

        // Serialize
        let json = serde_json::to_string(&session).unwrap();

        // Deserialize
        let restored: Session = serde_json::from_str(&json).unwrap();

        assert_eq!(restored.target.original, "test.com");
        assert_eq!(restored.hop(1).unwrap().sent, 1);
        assert_eq!(restored.hop(1).unwrap().received, 1);
    }

    #[test]
    fn test_session_reset_stats() {
        let target = Target::new(
            "test.com".to_string(),
            IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4)),
        );
        let config = Config::default();
        let mut session = Session::new(target, config);

        // Add some data
        session.total_sent = 100;
        session.complete = true;
        session.dest_ttl = Some(5);

        if let Some(hop) = session.hop_mut(1) {
            hop.record_sent();
            hop.record_response(
                IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 1)),
                Duration::from_millis(5),
            );
            // Add rate limit info that should be cleared on reset
            hop.rate_limit = Some(RateLimitInfo {
                suspected: true,
                confidence: 0.8,
                reason: Some("test".into()),
                hop_loss: 50.0,
                downstream_loss: Some(0.0),
                negative_checks: 0,
            });
        }

        // Reset
        session.reset_stats();

        // Verify reset
        assert_eq!(session.total_sent, 0);
        assert!(!session.complete);
        assert!(session.dest_ttl.is_none());
        assert_eq!(session.hop(1).unwrap().sent, 0);
        assert_eq!(session.hop(1).unwrap().received, 0);
        assert!(session.hop(1).unwrap().responders.is_empty());
        assert!(
            session.hop(1).unwrap().rate_limit.is_none(),
            "rate_limit should be cleared on reset"
        );
    }

    #[test]
    fn test_responder_stats_extreme_rtts() {
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1));
        let mut stats = ResponderStats::new(ip);

        // Test with sub-millisecond RTT
        stats.record_response(Duration::from_micros(100));
        assert_eq!(stats.min_rtt, Duration::from_micros(100));

        // Test with very high RTT (1 second)
        stats.record_response(Duration::from_secs(1));
        assert_eq!(stats.max_rtt, Duration::from_secs(1));

        // Average should be reasonable
        let avg_micros = stats.avg_rtt().as_micros();
        // (100 + 1_000_000) / 2 = 500_050
        assert!(avg_micros > 400_000 && avg_micros < 600_000);
    }

    #[test]
    fn test_hop_recent_results_tracking() {
        let mut hop = Hop::new(3);
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 1));

        // Send some probes with mixed results
        hop.record_sent();
        hop.record_response(ip, Duration::from_millis(10));
        assert_eq!(hop.recent_results.back(), Some(&true));

        hop.record_sent();
        hop.record_timeout();
        assert_eq!(hop.recent_results.back(), Some(&false));

        hop.record_sent();
        hop.record_response(ip, Duration::from_millis(10));
        assert_eq!(hop.recent_results.back(), Some(&true));

        // Check ordering: [true, false, true]
        let results: Vec<bool> = hop.recent_results.iter().copied().collect();
        assert_eq!(results, vec![true, false, true]);
    }

    #[test]
    fn test_responder_stats_rolling_window_capacity() {
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1));
        let mut stats = ResponderStats::new(ip);

        // Add 70 samples (more than 60 capacity)
        for i in 0..70 {
            stats.record_response(Duration::from_millis(i));
        }

        // Rolling window should be capped at 60
        assert_eq!(stats.recent.len(), 60);

        // Oldest entries should be dropped (first 10)
        // Most recent should be 60-69ms
        let first_entry = stats.recent.front().unwrap().unwrap();
        assert!(first_entry >= Duration::from_millis(10));
    }

    #[test]
    fn test_responder_stats_percentiles() {
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1));
        let mut stats = ResponderStats::new(ip);

        // Empty samples should return None
        assert!(stats.p50().is_none());
        assert!(stats.p95().is_none());
        assert!(stats.p99().is_none());

        // Add 100 samples: 1ms, 2ms, ..., 100ms
        for i in 1..=100 {
            stats.record_response(Duration::from_millis(i));
        }

        // p50 should be around 50ms (median)
        let p50 = stats.p50().unwrap();
        assert!(p50 >= Duration::from_millis(49) && p50 <= Duration::from_millis(51));

        // p95 should be around 95ms
        let p95 = stats.p95().unwrap();
        assert!(p95 >= Duration::from_millis(94) && p95 <= Duration::from_millis(96));

        // p99 should be around 99ms
        let p99 = stats.p99().unwrap();
        assert!(p99 >= Duration::from_millis(98) && p99 <= Duration::from_millis(100));
    }

    #[test]
    fn test_responder_stats_sample_history_capacity() {
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1));
        let mut stats = ResponderStats::new(ip);

        // Add 300 samples (more than 256 capacity)
        for i in 0..300 {
            stats.record_response(Duration::from_millis(i));
        }

        // Sample history should be capped at 256
        assert_eq!(stats.samples.len(), 256);

        // Oldest samples (0-43ms) should be dropped
        // p50 of remaining samples (44-299) should be around 171ms
        let p50 = stats.p50().unwrap();
        assert!(p50 >= Duration::from_millis(165) && p50 <= Duration::from_millis(180));
    }

    #[test]
    fn test_flow_path_stats_basic() {
        let mut fps = FlowPathStats::new();
        let ip1 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2));

        assert_eq!(fps.sent, 0);
        assert_eq!(fps.received, 0);
        assert!(fps.primary_responder.is_none());
        assert_eq!(fps.loss_pct(), 0.0);

        // Record 10 sends (no completed probes yet = 0% loss)
        for _ in 0..10 {
            fps.record_sent();
        }
        assert_eq!(fps.sent, 10);
        assert_eq!(fps.loss_pct(), 0.0); // No completed probes yet

        // Record 6 responses from ip1, 2 from ip2, 2 timeouts = 20% loss
        for _ in 0..6 {
            fps.record_response(ip1, Duration::from_millis(10));
        }
        for _ in 0..2 {
            fps.record_response(ip2, Duration::from_millis(20));
        }
        for _ in 0..2 {
            fps.record_timeout();
        }

        assert_eq!(fps.received, 8);
        assert_eq!(fps.timeouts, 2);
        assert!((fps.loss_pct() - 20.0).abs() < 0.01); // 2/10 = 20% loss
        assert_eq!(fps.primary_responder, Some(ip1)); // ip1 has most responses
        assert_eq!(fps.responder_counts.get(&ip1), Some(&6));
        assert_eq!(fps.responder_counts.get(&ip2), Some(&2));
        // 6 x 10 ms and 2 x 20 ms: mean 12.5 ms, variance 150 / 8 ms^2
        assert_eq!(fps.avg_rtt(), Some(Duration::from_micros(12_500)));
        assert!((fps.m2 - 150e6).abs() < 1.0, "{}", fps.m2);
    }

    #[test]
    fn test_hop_flow_tracking() {
        let mut hop = Hop::new(5);
        let ip1 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2));

        // No flows initially
        assert!(hop.flow_paths.is_empty());
        assert!(!hop.has_ecmp());
        assert!(hop.ecmp_paths().is_empty());
        assert_eq!(hop.path_count(), 0);

        // Record flow 0 probes - all to ip1
        for _ in 0..5 {
            hop.record_flow_sent(0);
            hop.record_flow_response(0, ip1, Duration::from_millis(10));
        }

        // Single flow doesn't count as ECMP
        assert!(!hop.has_ecmp());
        assert_eq!(hop.path_count(), 1);
        assert_eq!(hop.ecmp_paths(), vec![(0, ip1)]);

        // Record flow 1 probes - all to ip2 (different path!)
        for _ in 0..5 {
            hop.record_flow_sent(1);
            hop.record_flow_response(1, ip2, Duration::from_millis(15));
        }

        // Now ECMP is detected
        assert!(hop.has_ecmp());
        assert_eq!(hop.ecmp_kind(), EcmpKind::PerFlow);
        assert_eq!(hop.path_count(), 2);
        let paths = hop.ecmp_paths();
        assert_eq!(paths.len(), 2);
        assert!(paths.contains(&(0, ip1)));
        assert!(paths.contains(&(1, ip2)));
    }

    #[test]
    fn test_hop_flow_no_ecmp_same_responder() {
        let mut hop = Hop::new(3);
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));

        // Record multiple flows, all to same responder
        for flow_id in 0..4 {
            for _ in 0..3 {
                hop.record_flow_sent(flow_id);
                hop.record_flow_response(flow_id, ip, Duration::from_millis(10));
            }
        }

        // Same responder on all flows = no ECMP
        assert!(!hop.has_ecmp());
        assert_eq!(hop.ecmp_kind(), EcmpKind::None);
        assert_eq!(hop.path_count(), 1);
        assert_eq!(hop.ecmp_paths().len(), 4); // 4 flows, but all same responder
    }

    #[test]
    fn test_hop_per_packet_ecmp_single_flow() {
        let mut hop = Hop::new(4);
        let ip1 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2));

        // Alternate responders on one flow to emulate per-packet load balancing
        for i in 0..20 {
            let ip = if i % 2 == 0 { ip1 } else { ip2 };
            hop.record_response_with_mpls(ip, Duration::from_millis(10 + i), None);
            hop.record_flow_sent(0);
            hop.record_flow_response(0, ip, Duration::from_millis(10 + i));
        }

        assert_eq!(hop.ecmp_kind(), EcmpKind::PerPacket);
        assert!(hop.has_ecmp());
        assert_eq!(hop.path_count(), 2);
    }

    #[test]
    fn test_hop_per_packet_ecmp_single_flow_threshold_is_strict() {
        let mut hop = Hop::new(5);
        let ip1 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2));

        // Ratio is exactly 0.70 (7/10), which should NOT classify as per-packet ECMP.
        for i in 0..10 {
            let ip = if i < 7 { ip1 } else { ip2 };
            hop.record_response_with_mpls(ip, Duration::from_millis(10 + i), None);
        }

        assert_eq!(hop.ecmp_kind(), EcmpKind::None);
        assert!(!hop.has_ecmp());
    }

    #[test]
    fn test_hop_per_packet_ecmp_single_flow_min_samples_boundary() {
        let mut hop = Hop::new(5);
        let ip1 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2));

        // Exactly minimum sample size (8), with low primary ratio (5/8 = 0.625).
        for i in 0..8 {
            let ip = if i < 5 { ip1 } else { ip2 };
            hop.record_response_with_mpls(ip, Duration::from_millis(10 + i), None);
        }

        assert_eq!(hop.ecmp_kind(), EcmpKind::PerPacket);
        assert!(hop.has_ecmp());
    }

    #[test]
    fn test_hop_per_packet_ecmp_multi_flow_threshold_is_strict() {
        let mut hop = Hop::new(6);
        let ip1 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2));

        // Both flows are sampled and each has primary ratio 0.70, so this should
        // remain per-flow ECMP (not per-packet).
        for _ in 0..7 {
            hop.record_response_with_mpls(ip1, Duration::from_millis(10), None);
            hop.record_flow_sent(0);
            hop.record_flow_response(0, ip1, Duration::from_millis(10));
        }
        for _ in 0..3 {
            hop.record_response_with_mpls(ip2, Duration::from_millis(10), None);
            hop.record_flow_sent(0);
            hop.record_flow_response(0, ip2, Duration::from_millis(10));
        }
        for _ in 0..7 {
            hop.record_response_with_mpls(ip2, Duration::from_millis(10), None);
            hop.record_flow_sent(1);
            hop.record_flow_response(1, ip2, Duration::from_millis(10));
        }
        for _ in 0..3 {
            hop.record_response_with_mpls(ip1, Duration::from_millis(10), None);
            hop.record_flow_sent(1);
            hop.record_flow_response(1, ip1, Duration::from_millis(10));
        }

        assert_eq!(hop.ecmp_kind(), EcmpKind::PerFlow);
        assert!(hop.has_ecmp());
    }

    #[test]
    fn test_hop_per_packet_ecmp_multi_flow() {
        let mut hop = Hop::new(6);
        let ip1 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2));

        // Each flow sees both responders, so per-flow primaries are not concentrated.
        for flow_id in 0..4 {
            for i in 0..8 {
                let ip = if (flow_id + i) % 2 == 0 { ip1 } else { ip2 };
                hop.record_response_with_mpls(ip, Duration::from_millis(20 + i as u64), None);
                hop.record_flow_sent(flow_id as u8);
                hop.record_flow_response(flow_id as u8, ip, Duration::from_millis(20 + i as u64));
            }
        }

        assert_eq!(hop.ecmp_kind(), EcmpKind::PerPacket);
        assert!(hop.has_ecmp());
        assert_eq!(hop.path_count(), 2);
    }

    /// Hop where flow `i` has `flows[i].0` lost probes followed by replies with
    /// the RTTs (microseconds) in `flows[i].1`.
    fn hop_with_flows(flows: &[(u64, Vec<u64>)]) -> Hop {
        let ip = "192.0.2.1".parse().unwrap();
        let mut hop = Hop::new(1);
        for (id, (lost, rtts)) in flows.iter().enumerate() {
            for _ in 0..*lost {
                hop.record_flow_timeout(id as u8);
            }
            for &us in rtts {
                hop.record_flow_response(id as u8, ip, Duration::from_micros(us));
            }
        }
        hop
    }

    /// `n` RTTs spread over `base` +/- 3 ms.
    fn noisy(base: u64, n: u64) -> Vec<u64> {
        (0..n).map(|i| base - 3000 + (i * 2_377) % 6000).collect()
    }

    #[test]
    fn flow_rtt_is_recorded_per_flow() {
        let hop = hop_with_flows(&[(1, vec![1000, 3000]), (0, vec![9000]), (2, vec![])]);
        let avg = |id| hop.flow_paths[&id].avg_rtt();
        assert_eq!(avg(0), Some(Duration::from_micros(2000)));
        assert_eq!(avg(1), Some(Duration::from_micros(9000)));
        assert_eq!(avg(2), None, "no reply, no RTT");
        assert_eq!(hop.flow_paths[&0].m2, 2e6);
    }

    #[test]
    fn worse_flows_are_flagged() {
        let outlier = |flow_id, lossy, slow| FlowOutlier {
            flow_id,
            lossy,
            slow,
        };
        let healthy = || (0, noisy(20_000, 40));
        // Half the probes lost
        let hop = hop_with_flows(&[healthy(), healthy(), (20, noisy(20_000, 20)), healthy()]);
        assert_eq!(hop.flow_outliers(), [outlier(2, true, false)]);
        // Exactly 10 points above the others: 30% against 20%
        let lost = |n| (n, vec![20_000; 1000 - n as usize]);
        let hop = hop_with_flows(&[lost(300), lost(200), lost(200)]);
        assert_eq!(hop.flow_outliers(), [outlier(0, true, false)]);
        // Everything lost: no RTT at all
        let hop = hop_with_flows(&[healthy(), (20, vec![]), healthy()]);
        assert_eq!(hop.flow_outliers(), [outlier(1, true, false)]);
        // 10 ms slower
        let hop = hop_with_flows(&[healthy(), healthy(), healthy(), (0, noisy(30_000, 40))]);
        assert_eq!(hop.flow_outliers(), [outlier(3, false, true)]);
        // Zero variance on both sides still flags a real difference
        let flat = |us| (0, vec![us; 40]);
        let hop = hop_with_flows(&[flat(5000), flat(5000), flat(6000)]);
        assert_eq!(hop.flow_outliers(), [outlier(2, false, true)]);
        // Both at once
        let hop = hop_with_flows(&[(20, noisy(40_000, 20)), healthy(), healthy()]);
        assert_eq!(hop.flow_outliers(), [outlier(0, true, true)]);
        assert_eq!(hop.flow_outliers()[0].label(), "lossy, slow");
    }

    #[test]
    fn when_flows_split_the_slower_group_is_flagged_even_as_the_majority() {
        // A slow member can carry most of the flows, so the faster flow is
        // never flagged and the slower ones are, whichever group is larger.
        let slow = || (0, noisy(20_000, 40));
        let fast = || (0, noisy(5000, 40));
        let ids = |flows: &[(u64, Vec<u64>)]| -> Vec<u8> {
            let found = hop_with_flows(flows).flow_outliers();
            assert!(found.iter().all(|o| o.slow && !o.lossy));
            found.iter().map(|o| o.flow_id).collect()
        };
        assert_eq!(ids(&[slow(), slow(), slow(), fast()]), [0, 1, 2]);
        assert_eq!(ids(&[slow(), slow(), fast(), fast()]), [0, 1]);
        assert_eq!(ids(&[slow(), fast(), fast(), fast()]), [0]);
    }

    #[test]
    fn healthy_or_undersampled_flows_are_not_flagged() {
        let quiet = |flows: &[(u64, Vec<u64>)]| {
            let found = hop_with_flows(flows).flow_outliers();
            assert!(found.is_empty(), "{found:?}");
        };
        let healthy = || (0, noisy(20_000, 40));
        // Uneven but unremarkable loss and latency
        quiet(&[
            (3, noisy(20_000, 37)),
            (5, noisy(20_500, 35)),
            (1, noisy(19_500, 39)),
            (8, noisy(21_000, 32)),
        ]);
        // Significant but too small to matter: 0.9 ms, then 1.5 ms on 20 ms
        quiet(&[
            (0, vec![5000; 40]),
            (0, vec![5000; 40]),
            (0, vec![5900; 40]),
        ]);
        quiet(&[
            (0, vec![20_000; 40]),
            (0, vec![20_000; 40]),
            (0, vec![21_500; 40]),
        ]);
        // Too few probes on the bad flow
        quiet(&[healthy(), healthy(), healthy(), (19, vec![])]);
        // Enough probes, too few replies to judge latency
        quiet(&[healthy(), healthy(), (1, noisy(40_000, 19))]);
        // Fewer than three usable flows
        quiet(&[healthy(), (40, vec![])]);
        quiet(&[healthy(), (40, vec![]), (0, noisy(20_000, 5))]);
        // Nothing to compare
        quiet(&[(40, vec![]), (40, vec![]), (40, vec![])]);
        quiet(&[]);
    }

    #[test]
    fn flow_stats_without_rtt_fields_still_load() {
        // A session saved before per-flow RTT was recorded
        let old = r#"{"sent":40,"received":40,"timeouts":0,"primary_responder":"192.0.2.1"}"#;
        let mut hop = hop_with_flows(&[(0, vec![9000; 40]), (0, vec![1000; 40])]);
        for id in 2..4 {
            let flow: FlowPathStats = serde_json::from_str(old).unwrap();
            assert_eq!(flow.avg_rtt(), None);
            hop.flow_paths.insert(id, flow);
        }
        // Flow 0 is judged against flow 1 only; old flows never look slow.
        let slow: Vec<_> = hop.flow_outliers().iter().map(|o| o.flow_id).collect();
        assert_eq!(slow, [0]);
        // All flows from an old file: nothing to compare.
        for id in 0..2 {
            let flow = serde_json::from_str(old).unwrap();
            hop.flow_paths.insert(id, flow);
        }
        assert!(hop.flow_outliers().is_empty());
        // New fields survive a round trip.
        let json = serde_json::to_string(&hop_with_flows(&[(0, vec![1000, 3000])])).unwrap();
        let back: Hop = serde_json::from_str(&json).unwrap();
        assert_eq!(back.flow_paths[&0].rtt_samples, 2);
        assert_eq!(back.flow_paths[&0].mean_rtt, 2000.0);
        assert_eq!(back.flow_paths[&0].m2, 2e6);
    }

    #[test]
    fn test_session_reset_clears_flow_paths() {
        let target = Target::new(
            "test.com".to_string(),
            IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4)),
        );
        let config = Config::default();
        let mut session = Session::new(target, config);

        // Add flow data
        if let Some(hop) = session.hop_mut(1) {
            hop.record_flow_sent(0);
            hop.record_flow_response(
                0,
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                Duration::from_millis(5),
            );
        }

        assert!(!session.hop(1).unwrap().flow_paths.is_empty());

        // Reset should clear flow_paths
        session.reset_stats();
        assert!(session.hop(1).unwrap().flow_paths.is_empty());
    }

    /// Feed `seq` (indices into `ips`) through flap detection on a fresh hop.
    fn hop_after_flap_sequence(ips: &[IpAddr], seq: impl IntoIterator<Item = usize>) -> Hop {
        let mut hop = Hop::new(5);
        for i in seq {
            hop.record_response_detecting_flaps(ips[i], Duration::from_millis(10), None);
        }
        hop
    }

    fn flap_ips(n: u8) -> Vec<IpAddr> {
        (1..=n)
            .map(|i| IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, i)))
            .collect()
    }

    #[test]
    fn test_route_flap_per_packet_balancing_never_flaps() {
        let ips = flap_ips(3);

        // Strict round-robin across two and three responders.
        for n in [2, 3] {
            let hop = hop_after_flap_sequence(&ips, (0..300).map(|i| i % n));
            assert!(hop.route_changes.is_empty(), "round-robin over {n}");
        }

        // Real per-packet balancers interleave other traffic, so the responder
        // a probe hits is effectively random. Deterministic xorshift, 50/50.
        let mut x: u32 = 0x9E37_79B9;
        let random = (0..600).map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 16) as usize % 2
        });
        let hop = hop_after_flap_sequence(&ips, random);
        assert_eq!(hop.ecmp_kind(), EcmpKind::PerPacket);
        assert!(
            hop.route_changes.is_empty(),
            "per-packet ECMP recorded {} flaps",
            hop.route_changes.len()
        );
    }

    #[test]
    fn test_route_flap_genuine_change_records_one_flap() {
        let ips = flap_ips(2);
        // A long, stable history on ip1, then the path moves to ip2 for good.
        let seq = std::iter::repeat_n(0, 200).chain(std::iter::repeat_n(1, 20));
        let hop = hop_after_flap_sequence(&ips, seq);
        assert_eq!(hop.route_changes.len(), 1);
        assert_eq!(hop.route_changes[0].from_ip, ips[0]);
        assert_eq!(hop.route_changes[0].to_ip, ips[1]);
        // Confirmed after a few rounds of the new responder, not after it
        // outnumbers the old one's entire history.
        assert_eq!(
            hop.route_changes[0].at_seq,
            200 + Hop::FLAP_CONFIRM_RESPONSES
        );

        // A change early in the session is still reported.
        let seq = std::iter::repeat_n(0, 5).chain(std::iter::repeat_n(1, 10));
        let hop = hop_after_flap_sequence(&ips, seq);
        assert_eq!(hop.route_changes.len(), 1);
    }

    #[test]
    fn test_route_flap_brief_blip_does_not_flap() {
        let ips = flap_ips(2);
        let blip = Hop::FLAP_CONFIRM_RESPONSES as usize - 1;
        let seq = std::iter::repeat_n(0, 20)
            .chain(std::iter::repeat_n(1, blip))
            .chain(std::iter::repeat_n(0, 20));
        let hop = hop_after_flap_sequence(&ips, seq);
        assert!(hop.route_changes.is_empty());
    }

    #[test]
    fn test_route_flap_capped_history() {
        // Test that route_changes is capped at MAX_ROUTE_CHANGES (50)
        let mut hop = Hop::new(5);
        let ip1 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2));

        // Manually add route changes to test cap
        for i in 0..55 {
            hop.route_changes.push(RouteChange {
                from_ip: if i % 2 == 0 { ip1 } else { ip2 },
                to_ip: if i % 2 == 0 { ip2 } else { ip1 },
                at_seq: i as u64,
            });

            // Simulate cap behavior
            if hop.route_changes.len() > Hop::MAX_ROUTE_CHANGES {
                hop.route_changes.remove(0);
            }
        }

        // Should be capped at 50
        assert_eq!(hop.route_changes.len(), Hop::MAX_ROUTE_CHANGES);
        // Oldest entries should be removed (entries 0-4 removed, 5-54 remain)
        assert_eq!(hop.route_changes[0].at_seq, 5);
    }

    #[test]
    fn test_route_flap_reset_clears() {
        // Test that reset_stats() clears route_changes
        let target = Target::new(
            "test.com".to_string(),
            IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4)),
        );
        let config = Config::default();
        let mut session = Session::new(target, config);

        let ip1 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2));

        // Add a route change manually
        if let Some(hop) = session.hop_mut(1) {
            hop.route_changes.push(RouteChange {
                from_ip: ip1,
                to_ip: ip2,
                at_seq: 10,
            });
        }

        assert!(!session.hop(1).unwrap().route_changes.is_empty());

        // Reset should clear
        session.reset_stats();
        assert!(session.hop(1).unwrap().route_changes.is_empty());
    }

    #[test]
    fn test_multi_flow_no_flap_detection() {
        // Test that record_response_with_mpls (used in multi-flow mode)
        // does NOT record route changes - only record_response_detecting_flaps does
        let mut hop = Hop::new(5);
        let ip1 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2));

        // ip1 gets 3 responses
        for _ in 0..3 {
            hop.record_response_with_mpls(ip1, Duration::from_millis(10), None);
        }

        // ip2 gets 6 responses (exceeds margin of +2 and past threshold of 5)
        for _ in 0..6 {
            hop.record_response_with_mpls(ip2, Duration::from_millis(10), None);
        }

        // primary should be ip2 (most frequent)
        assert_eq!(hop.primary, Some(ip2));
        // But no route change should be recorded (multi-flow path)
        assert!(
            hop.route_changes.is_empty(),
            "record_response_with_mpls should NOT record flaps (multi-flow mode)"
        );
    }

    #[test]
    fn test_estimate_return_hops_ipv4() {
        // Response TTL 62 -> init=64 -> return=2 hops
        assert_eq!(estimate_return_hops(62, false), 2);
        // Response TTL 126 -> init=128 -> return=2 hops
        assert_eq!(estimate_return_hops(126, false), 2);
        // Response TTL 253 -> init=255 -> return=2 hops
        assert_eq!(estimate_return_hops(253, false), 2);
        // Response TTL 64 -> init=64 -> return=0 hops (same machine)
        assert_eq!(estimate_return_hops(64, false), 0);
        // Response TTL 1 -> init=64 -> return=63 hops
        assert_eq!(estimate_return_hops(1, false), 63);
    }

    #[test]
    fn test_estimate_return_hops_ipv6() {
        // Response TTL 62 -> init=64 -> return=2 hops
        assert_eq!(estimate_return_hops(62, true), 2);
        // Response TTL 126 -> init=128 -> return=2 hops (Windows IPv6)
        assert_eq!(estimate_return_hops(126, true), 2);
        // Response TTL 200 -> init=255 -> return=55 hops
        assert_eq!(estimate_return_hops(200, true), 55);
    }

    #[test]
    fn test_asymmetry_detection_symmetric() {
        let mut info = AsymmetryInfo::default();
        // Forward=5, response_ttl=59 -> return=5 hops (from init=64)
        // diff = |5-5| = 0, symmetric
        for _ in 0..10 {
            info.record_response(5, 59, false);
        }
        assert!(!info.suspected, "Symmetric path should not be flagged");
        assert_eq!(info.symmetric_samples, 10);
        assert_eq!(info.asymmetric_samples, 0);
    }

    #[test]
    fn test_asymmetry_detection_asymmetric() {
        let mut info = AsymmetryInfo::default();
        // Forward=5, response_ttl=54 -> return=10 hops (from init=64)
        // diff = |10-5| = 5, asymmetric (>= threshold of 3)
        for _ in 0..10 {
            info.record_response(5, 54, false);
        }
        assert!(info.suspected, "Asymmetric path should be flagged");
        assert_eq!(info.asymmetric_samples, 10);
        assert_eq!(info.symmetric_samples, 0);
        assert!(info.confidence > 0.5);
    }

    #[test]
    fn test_asymmetry_min_samples() {
        let mut info = AsymmetryInfo::default();
        // Add only 3 asymmetric samples (below min of 5)
        for _ in 0..3 {
            info.record_response(5, 54, false);
        }
        assert!(!info.suspected, "Should not flag with insufficient samples");

        // Add 2 more to reach threshold
        for _ in 0..2 {
            info.record_response(5, 54, false);
        }
        assert!(info.suspected, "Should flag once min samples reached");
    }

    #[test]
    fn test_asymmetry_mixed_results() {
        let mut info = AsymmetryInfo::default();
        // Mix of symmetric and asymmetric samples
        // 7 symmetric (return=5, forward=5, diff=0)
        for _ in 0..7 {
            info.record_response(5, 59, false);
        }
        // 3 asymmetric (return=10, forward=5, diff=5)
        for _ in 0..3 {
            info.record_response(5, 54, false);
        }

        // 30% asymmetric is below 50% threshold
        assert!(
            !info.suspected,
            "Below 50% asymmetric should not be flagged"
        );
        assert_eq!(info.symmetric_samples, 7);
        assert_eq!(info.asymmetric_samples, 3);
    }

    #[test]
    fn test_hop_record_response_ttl() {
        let mut hop = Hop::new(5);
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));

        // Record some responses first
        for _ in 0..10 {
            hop.record_response(ip, Duration::from_millis(10));
            hop.record_response_ttl(54, false); // asymmetric
        }

        assert!(hop.asymmetry.is_some());
        let asym = hop.asymmetry.as_ref().unwrap();
        assert!(asym.suspected);
        assert!(hop.has_asymmetry());
    }

    #[test]
    fn test_asymmetry_reset_clears() {
        let target = Target::new(
            "test.com".to_string(),
            IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4)),
        );
        let config = Config::default();
        let mut session = Session::new(target, config);

        // Add asymmetry data
        if let Some(hop) = session.hop_mut(1) {
            for _ in 0..10 {
                hop.record_response_ttl(54, false);
            }
        }

        assert!(session.hop(1).unwrap().asymmetry.is_some());

        // Reset should clear
        session.reset_stats();
        assert!(session.hop(1).unwrap().asymmetry.is_none());
    }

    #[test]
    fn test_ttl_manip_normal() {
        let mut info = TtlManipInfo::default();
        for _ in 0..10 {
            info.record_sample(5, 0); // Normal: quoted=0
        }
        assert!(!info.suspected);
        assert_eq!(info.normal_samples, 10);
        assert_eq!(info.anomalous_samples, 0);
    }

    #[test]
    fn test_ttl_manip_anomalous_quoted() {
        let mut info = TtlManipInfo::default();
        for _ in 0..10 {
            info.record_sample(5, 3); // Anomalous: quoted=3 (should be 0 or 1)
        }
        assert!(info.suspected);
        assert_eq!(info.anomalous_samples, 10);
    }

    #[test]
    fn test_ttl_manip_no_decrement() {
        let mut info = TtlManipInfo::default();
        for _ in 0..10 {
            info.record_sample(5, 5); // No decrement: quoted=sent
        }
        assert!(info.suspected);
        assert!(info.no_decrement_samples > 0);
        assert!(info.confidence >= 0.9);
    }

    #[test]
    fn test_ttl_manip_hop1_not_false_positive() {
        let mut info = TtlManipInfo::default();
        for _ in 0..10 {
            info.record_sample(1, 1); // Hop 1: sent=1, quoted=1 is NORMAL
        }
        assert!(!info.suspected); // Should NOT trigger
        assert_eq!(info.no_decrement_samples, 0); // Guarded by sent_ttl > 1
    }

    #[test]
    fn test_ttl_manip_min_samples() {
        let mut info = TtlManipInfo::default();
        for _ in 0..3 {
            info.record_sample(5, 5);
        }
        assert!(!info.suspected); // Not enough samples yet
    }

    #[test]
    fn test_ttl_manip_hysteresis_clear() {
        let mut info = TtlManipInfo::default();
        // Trigger detection with anomalous samples
        for _ in 0..10 {
            info.record_sample(5, 3);
        }
        assert!(info.suspected);
        // Anomaly rate: 10/10 = 100%

        // Add many normal samples to bring anomaly rate well below 30% threshold
        // The detection can oscillate near the threshold, so we need to go well below.
        // After 50 normal samples: 10/60 = 16.7% which is comfortably < 30%
        for _ in 0..50 {
            info.record_sample(5, 0);
        }
        assert!(!info.suspected);
    }

    #[test]
    fn test_hop_record_ttl_manip_check() {
        let mut hop = Hop::new(5);
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));

        // Record some responses first
        for _ in 0..10 {
            hop.record_response(ip, Duration::from_millis(10));
            hop.record_ttl_manip_check(3); // anomalous
        }

        assert!(hop.ttl_manip.is_some());
        let ttl_info = hop.ttl_manip.as_ref().unwrap();
        assert!(ttl_info.suspected);
        assert!(hop.has_ttl_manip());
    }

    #[test]
    fn test_ttl_manip_reset_clears() {
        let target = Target::new(
            "test.com".to_string(),
            IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4)),
        );
        let config = Config::default();
        let mut session = Session::new(target, config);

        // Add TTL manipulation data
        if let Some(hop) = session.hop_mut(1) {
            for _ in 0..10 {
                hop.record_ttl_manip_check(3);
            }
        }

        assert!(session.hop(1).unwrap().ttl_manip.is_some());

        // Reset should clear
        session.reset_stats();
        assert!(session.hop(1).unwrap().ttl_manip.is_none());
    }

    #[test]
    fn test_session_lock_write_bumps_render_generation() {
        let target = Target::new(
            "test.com".to_string(),
            IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4)),
        );
        let lock = SessionLock::new(Session::new(target, Config::default()));
        assert_eq!(lock.read().render_generation, 0);

        // Any write-guard release bumps, regardless of which field changed.
        lock.write().total_sent += 1;
        assert_eq!(lock.read().render_generation, 1);
        lock.write().reset_stats();
        assert_eq!(lock.read().render_generation, 2);

        // Reads never bump.
        let snap = lock.read().snapshot_for_render();
        assert_eq!(lock.read().render_generation, 2);
        assert_eq!(snap.render_generation, 2);
        assert!(snap.events.is_empty());
    }

    #[test]
    fn test_target_new() {
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));
        let target = Target::new("google.com".to_string(), ip);

        assert_eq!(target.original, "google.com");
        assert_eq!(target.resolved, ip);
        assert!(target.hostname.is_none());
        assert!(target.aliases.is_empty());
    }

    #[test]
    fn test_target_display_name_no_aliases() {
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));
        let target = Target::new("google.com".to_string(), ip);

        assert_eq!(target.display_name(), "google.com");
    }

    #[test]
    fn test_target_display_name_with_aliases() {
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(142, 250, 80, 46));
        let mut target = Target::new("google.com".to_string(), ip);
        target.aliases = vec!["www.google.com".to_string()];

        assert_eq!(target.display_name(), "google.com (+1 more)");
    }

    #[test]
    fn test_target_display_name_multiple_aliases() {
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(142, 250, 80, 46));
        let mut target = Target::new("google.com".to_string(), ip);
        target.aliases = vec![
            "www.google.com".to_string(),
            "mail.google.com".to_string(),
            "maps.google.com".to_string(),
        ];

        assert_eq!(target.display_name(), "google.com (+3 more)");
    }

    /// Parse a saved session whose `started_at` is `value`.
    fn session_started_at(value: &str) -> serde_json::Result<Session> {
        let session = Session::new(
            Target::new("example.test".into(), "192.0.2.1".parse().unwrap()),
            Config::default(),
        );
        let mut json = serde_json::to_value(session).unwrap();
        json["started_at"] = value.into();
        serde_json::from_str(&json.to_string())
    }

    #[test]
    fn started_at_reads_files_from_older_versions() {
        // The first value was written by ttl 0.27.2, which padded fractional
        // seconds to 3, 6, or 9 digits. The last column is what is written now.
        for (saved, nanos, written) in [
            (
                "2026-12-22T10:48:42.273423980Z",
                1_797_936_522_273_423_980,
                "2026-12-22T10:48:42.27342398Z",
            ),
            (
                "2026-12-22T10:48:42.120Z",
                1_797_936_522_120_000_000,
                "2026-12-22T10:48:42.12Z",
            ),
            (
                "2026-12-22T10:48:42Z",
                1_797_936_522_000_000_000,
                "2026-12-22T10:48:42Z",
            ),
            (
                "2026-12-22T10:48:42.273423981+00:00",
                1_797_936_522_273_423_981,
                "2026-12-22T10:48:42.273423981Z",
            ),
            (
                "2026-12-22T12:48:42+02:00",
                1_797_936_522_000_000_000,
                "2026-12-22T10:48:42Z",
            ),
        ] {
            let session = session_started_at(saved).unwrap();
            assert_eq!(session.started_at.as_nanosecond(), nanos, "{saved}");
            let json = serde_json::to_value(&session).unwrap();
            assert_eq!(json["started_at"], written);
        }
    }

    #[test]
    fn corrupt_started_at_is_an_error_and_extremes_do_not_panic() {
        for bad in [
            "",
            "garbage",
            "2026-12-22T10:48:42",
            "2026-99-22T10:48:42Z",
            "2026-12-22T10:48:42+99:99",
            "9999-12-31T23:59:59Z",
            "+262142-12-31T23:59:59Z",
        ] {
            assert!(session_started_at(bad).is_err(), "{bad}");
        }
        for extreme in [Timestamp::MIN, Timestamp::MAX] {
            let session = session_started_at(&extreme.to_string()).unwrap();
            assert_eq!(session.started_at, extreme);
            assert!(session.offset_ms() > 0);
        }
    }
}
