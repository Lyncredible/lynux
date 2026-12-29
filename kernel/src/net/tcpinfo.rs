//! getsockopt(TCP_INFO): Linux's struct tcp_info.
use alloc::vec;
use alloc::vec::Vec;
use smoltcp::socket::tcp::{Info, State};
use smoltcp::time::Instant;

const LEN: usize = 280;
const MSS_DEFAULT: u32 = 536;
/// TCP_INFINITE_SSTHRESH.
const NO_SSTHRESH: u32 = 0x7fff_ffff;
const INIT_CWND: u32 = 10;

const OPT_TIMESTAMPS: u8 = 1;
const OPT_SACK: u8 = 2;
const OPT_WSCALE: u8 = 4;

const CA_OPEN: u8 = 0;
const CA_LOSS: u8 = 4;

struct Out(Vec<u8>);

impl Out {
    fn new(state: u8) -> Out {
        let mut o = Out(vec![0; LEN]);
        o.0[0] = state;
        o.u32(80, INIT_CWND);
        o.u32(88, 3); // tcpi_reordering
        // No pacing: ~0, as are unset rates.
        o.u64(104, u64::MAX);
        o.u64(112, u64::MAX);
        o
    }
    fn u32(&mut self, at: usize, v: u32) {
        self.0[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, at: usize, v: u64) {
        self.0[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }
}

/// Linux's TCP_* state numbers.
pub fn state(s: State) -> u8 {
    match s {
        State::Established => 1,
        State::SynSent => 2,
        State::SynReceived => 3,
        State::FinWait1 => 4,
        State::FinWait2 => 5,
        // Linux's socket is closed by then; a timewait one stands in.
        State::TimeWait | State::Closed => 7,
        State::CloseWait => 8,
        State::LastAck => 9,
        State::Listen => 10,
        State::Closing => 11,
    }
}

/// A listener: `queued` connections of at most `max` wait for accept.
pub fn listener(queued: usize, max: usize) -> Vec<u8> {
    let mut o = Out::new(10);
    o.u32(24, queued as u32);
    o.u32(28, max as u32);
    o.0
}

/// A socket that was never connected.
pub fn unused() -> Vec<u8> {
    let mut o = Out::new(7);
    o.0[7] = 1; // tcpi_delivery_rate_app_limited
    o.u32(8, 1_000_000);
    o.u32(16, MSS_DEFAULT);
    o.u32(76, NO_SSTHRESH);
    o.u32(148, u32::MAX);
    o.0
}

/// As tcp_disconnect leaves it: the options the peer agreed to are gone.
pub fn disconnected(mut v: Vec<u8>) -> Vec<u8> {
    v[5] = 0; // tcpi_options
    v[6] = 0; // tcpi_snd_wscale, tcpi_rcv_wscale
    v
}

/// A connection, whose path carries `pmtu` with `hdr` octets of IP and TCP
/// headers.
pub fn connection(s: State, i: &Info, pmtu: u32, hdr: u32, now: Instant) -> Vec<u8> {
    let st = &i.stats;
    let mut o = Out::new(state(s));
    let mss = if st.mss > 0 {
        st.mss as u32
    } else {
        MSS_DEFAULT
    };
    let since = |t: Option<Instant>| t.map_or(0, |t| (now - t).total_millis() as u32);

    let lost = st.retransmits > 0;
    o.0[1] = if lost { CA_LOSS } else { CA_OPEN };
    o.0[2] = st.retransmits;
    o.0[3] = st.probes;
    o.0[4] = st.backoff.max(st.probe_backoff);
    if st.opened {
        let mut opts = 0;
        if st.timestamps {
            opts |= OPT_TIMESTAMPS;
        }
        if st.sack {
            opts |= OPT_SACK;
        }
        if let Some(remote) = st.remote_win_scale {
            opts |= OPT_WSCALE;
            o.0[6] = remote & 15 | st.local_win_scale << 4;
        }
        o.0[5] = opts;
    }
    o.0[7] = (i.unsent == 0) as u8;
    o.u32(8, i.rto * 1000);
    let received = st.data_segs_in > 0;
    o.u32(12, if received { 40_000 } else { 0 });
    o.u32(16, mss);
    o.u32(20, (st.max_seg_in as u32).max(MSS_DEFAULT));
    o.u32(24, i.in_flight);
    if lost {
        o.u32(32, i.in_flight);
        o.u32(36, i.resent);
    }
    o.u32(44, since(st.last_data_sent));
    o.u32(52, since(st.last_data_recv));
    o.u32(56, since(st.last_ack_recv));
    if st.opened {
        o.u32(60, pmtu);
        let options = if st.timestamps { 12 } else { 0 };
        o.u32(84, pmtu - hdr - options);
        o.u32(64, i.local_window as u32);
        o.u32(96, i.local_window as u32);
        o.u32(232, i.local_window as u32);
    }
    o.u32(68, st.srtt);
    o.u32(72, st.rttvar);
    o.u32(76, NO_SSTHRESH);
    if i.cwnd < u32::MAX as usize {
        o.u32(80, (i.cwnd as u32 / mss).max(1));
    }
    o.u32(100, st.total_retrans);
    o.u64(120, st.bytes_acked);
    o.u64(128, st.bytes_received + i.fin_received as u64);
    o.u32(136, st.segs_out);
    o.u32(140, st.segs_in);
    o.u32(144, i.unsent as u32);
    o.u32(148, if st.min_rtt > 0 { st.min_rtt } else { u32::MAX });
    o.u32(152, st.data_segs_in);
    o.u32(156, st.data_segs_out);
    // What one round trip delivers, once data was acknowledged.
    if st.delivered > 0 && st.min_rtt > 0 {
        let sent = st.bytes_sent - st.bytes_retrans;
        o.u64(160, sent.min(mss as u64) * 1_000_000 / st.min_rtt as u64);
    }
    let syn = st.opened as u32;
    o.u32(192, st.delivered + syn);
    o.u64(200, st.bytes_sent);
    o.u64(208, st.bytes_retrans);
    o.u32(224, st.out_of_order);
    o.u32(228, i.remote_window as u32);
    o.0[240..242].copy_from_slice(&st.total_rto.to_le_bytes());
    o.0
}
