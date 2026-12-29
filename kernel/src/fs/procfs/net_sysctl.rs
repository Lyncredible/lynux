//! /proc/sys/net: Linux 7.0's entries, modes and defaults (net_table.rs),
//! with conf and neigh directories for each interface of the reader's
//! network namespace. Values are per namespace (NetNs::sysctl); the port,
//! ping and backlog settings take effect (net::NetNs), the rest are kept.
use super::*;

use super::net_table::{CONF4, CONF6, NEIGH4, NEIGH6, NET};

/// Entries only the "default" neigh directory has (Linux's neigh_table
/// garbage collection settings).
const NEIGH_TABLE_ONLY: [&str; 4] = ["gc_interval", "gc_thresh1", "gc_thresh2", "gc_thresh3"];

fn links() -> Vec<(&'static str, u32)> {
    crate::net::current()
        .links
        .lock()
        .iter()
        .map(|l| (l.name, l.mtu))
        .collect()
}

fn ino_of(path: &str) -> u64 {
    // FNV-1a, in a range of its own.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in path.bytes() {
        h = (h ^ b as u64).wrapping_mul(0x100_0000_01b3);
    }
    0x0300_0000_0000 | (h & 0xff_ffff_ffff)
}

/// The per-interface table of `fam`/`kind` (ipv4 or ipv6, conf or neigh).
fn dev_table(fam: &str, kind: &str) -> Option<&'static [(&'static str, u32, &'static str)]> {
    Some(match (fam, kind) {
        ("ipv4", "conf") => &CONF4,
        ("ipv6", "conf") => &CONF6,
        ("ipv4", "neigh") => &NEIGH4,
        ("ipv6", "neigh") => &NEIGH6,
        _ => return None,
    })
}

/// The directories of `fam`/`kind`: all (conf only), default, then each
/// interface.
fn devs(kind: &str) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    if kind == "conf" {
        v.push("all".into());
    }
    v.push("default".into());
    v.extend(links().into_iter().map(|(n, _)| n.to_string()));
    v
}

/// Mode and default of the file at `path`, if there is one.
fn entry(path: &str) -> Option<(u32, String)> {
    if let Some((_, m, d)) = NET.iter().find(|(p, _, _)| *p == path) {
        return Some((*m, d.to_string()));
    }
    let mut it = path.split('/');
    let (fam, kind, dev, key) = (it.next()?, it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || !devs(kind).iter().any(|d| d == dev) {
        return None;
    }
    if kind == "neigh" && dev != "default" && NEIGH_TABLE_ONLY.contains(&key) {
        return None;
    }
    let (_, m, d) = dev_table(fam, kind)?.iter().find(|(k, _, _)| *k == key)?;
    // Where Linux's all and lo start out other than default.
    let d = match (fam, kind, dev, key) {
        ("ipv4", "conf", "all", "accept_source_route") => "0".into(),
        ("ipv4", "conf", "lo", "disable_policy" | "disable_xfrm") => "1".into(),
        ("ipv6", "conf", "all", "accept_dad") => "0".into(),
        ("ipv6", "conf", "lo", "accept_dad" | "use_tempaddr") => "-1".into(),
        ("ipv6", "conf", d, "mtu") if d != "all" && d != "default" => links()
            .iter()
            .find(|(n, _)| *n == d)
            .map(|(_, mtu)| format!("{mtu}"))
            .unwrap_or_else(|| d.to_string()),
        _ => d.to_string(),
    };
    Some((*m, d))
}

fn is_dir(path: &str) -> bool {
    if NET.iter().any(|(p, _, _)| {
        p.len() > path.len() && p.starts_with(path) && p.as_bytes()[path.len()] == b'/'
    }) {
        return true;
    }
    let parts: Vec<&str> = path.split('/').collect();
    match parts.as_slice() {
        [fam] => *fam == "ipv4" || *fam == "ipv6",
        [fam, kind] => dev_table(fam, kind).is_some(),
        [fam, kind, dev] => dev_table(fam, kind).is_some() && devs(kind).iter().any(|d| d == dev),
        _ => false,
    }
}

fn children(path: &str) -> Vec<(String, Kind)> {
    let mut v: Vec<(String, Kind)> = Vec::new();
    let mut add = |n: &str, k: Kind| {
        if !v.iter().any(|(x, _)| x == n) {
            v.push((n.to_string(), k));
        }
    };
    let pre = if path.is_empty() {
        String::new()
    } else {
        format!("{path}/")
    };
    for (p, _, _) in NET.iter() {
        if let Some(rest) = p.strip_prefix(pre.as_str()) {
            match rest.split_once('/') {
                Some((d, _)) => add(d, Kind::Dir),
                None => add(rest, Kind::File),
            }
        }
    }
    let parts: Vec<&str> = path.split('/').collect();
    match parts.as_slice() {
        [fam] if *fam == "ipv4" || *fam == "ipv6" => {
            add("conf", Kind::Dir);
            add("neigh", Kind::Dir);
        }
        [fam, kind] if dev_table(fam, kind).is_some() => {
            for d in devs(kind) {
                add(&d, Kind::Dir);
            }
        }
        [fam, kind, dev] => {
            if let Some(t) = dev_table(fam, kind) {
                for (k, _, _) in t.iter() {
                    if *kind == "neigh" && *dev != "default" && NEIGH_TABLE_ONLY.contains(k) {
                        continue;
                    }
                    add(k, Kind::File);
                }
            }
        }
        _ => {}
    }
    v
}

/// Whether every field of `s` is an integer (proc_dointvec and friends).
fn numeric(s: &str) -> bool {
    let mut n = 0;
    for x in s.split_whitespace() {
        if x.parse::<i128>().is_err() {
            return false;
        }
        n += 1;
    }
    n > 0
}

/// The value at `path` in the reader's namespace.
fn value(path: &str, def: &str) -> String {
    crate::net::current()
        .sysctl
        .lock()
        .get(path)
        .cloned()
        .unwrap_or_else(|| def.to_string())
}

/// Store `new` at `path` in the writer's namespace, with the entries
/// Linux moves along. ipv4's ip_forward and conf/all/forwarding are one
/// value; a change of it (only a change: devinet_sysctl_forward) sets
/// every ipv4 conf directory's forwarding (inet_forward_change). ipv6's
/// conf/all/forwarding sets every ipv6 one's on any write
/// (addrconf_fixup_forwarding). nf_hooks_lwtunnel, once on, stays on
/// (EBUSY), checked under the same lock as the store.
fn store(path: &str, new: String) -> KResult<()> {
    const V4_ALL: &str = "ipv4/conf/all/forwarding";
    let fam = match path {
        "ipv4/ip_forward" | V4_ALL => Some("ipv4"),
        "ipv6/conf/all/forwarding" => Some("ipv6"),
        _ => None,
    };
    let dirs = if fam.is_some() || path.starts_with("ipv6/conf/all/") {
        devs("conf")
    } else {
        Vec::new()
    };
    let ns = crate::net::current();
    let parts: Vec<&str> = path.split('/').collect();
    if let [fam, "neigh", dev, key] = parts[..] {
        let v = new.parse().map_err(|_| EINVAL)?;
        crate::net::neigh::set_conf(&ns, fam, dev, key, v, true);
        return Ok(());
    }
    let mut m = ns.sysctl.lock();
    if path == "netfilter/nf_hooks_lwtunnel"
        && m.get(path).map(|v| v.as_str()) == Some("1")
        && new == "0"
    {
        return Err(EBUSY);
    }
    let fan = match fam {
        Some("ipv4") => m.get(V4_ALL).map_or("0", |v| v.as_str()) != new,
        Some(_) => true,
        None => false,
    };
    if fan {
        for d in &dirs {
            m.insert(format!("{}/conf/{d}/forwarding", fam.unwrap()), new.clone());
        }
    }
    if fam == Some("ipv4") {
        m.insert("ipv4/ip_forward".into(), new.clone());
        m.insert(V4_ALL.into(), new.clone());
    }
    // The initial namespace's are the ones that count.
    if alloc::sync::Arc::ptr_eq(&ns, &crate::net::init_ns()) {
        use crate::net::sockopt as o;
        let mem = match path {
            "core/wmem_default" => Some(&o::WMEM_DEFAULT),
            "core/rmem_default" => Some(&o::RMEM_DEFAULT),
            "core/wmem_max" => Some(&o::WMEM_MAX),
            "core/rmem_max" => Some(&o::RMEM_MAX),
            _ => None,
        };
        if let (Some(m), Ok(v)) = (mem, new.parse()) {
            m.store(v, core::sync::atomic::Ordering::Relaxed);
        }
    }
    // addrconf_disable_ipv6, addrconf_sysctl_addr_gen_mode: all is for each.
    let key = path
        .strip_prefix("ipv6/conf/")
        .and_then(|p| p.split_once('/'));
    if let Some((dev, key @ ("disable_ipv6" | "addr_gen_mode" | "forwarding"))) = key {
        let fresh = m.get(path).map_or("0", |v| v.as_str()) != new;
        if dev == "all" {
            for d in &dirs {
                m.insert(format!("ipv6/conf/{d}/{key}"), new.clone());
            }
        }
        m.insert(path.into(), new);
        drop(m);
        ns.conf6_changed(fresh && key == "addr_gen_mode");
        return Ok(());
    }
    let echo = [
        "ipv4/icmp_echo_ignore_all",
        "ipv4/icmp_echo_ignore_broadcasts",
        "ipv6/icmp/echo_ignore_all",
        "ipv6/icmp/echo_ignore_multicast",
    ];
    let echo = echo.iter().position(|&p| p == path);
    m.insert(path.into(), new);
    drop(m);
    if let Some(i) = echo {
        // As it is by then: others may be writing too.
        ns.with(|s| {
            let on = ns.sysctl.lock().get(path).is_some_and(|v| v != "0");
            s.iface.set_no_echo(i, on);
        });
    }
    if path == "ipv4/tcp_max_tw_buckets" {
        let [max] = ns.sysctl_ints(path, [8192]);
        // Any user can set it in a namespace; all are looked at at times.
        ns.with(|s| s.tw_max = max.clamp(0, 16384) as usize);
    }
    if path == "ipv4/tcp_stdurg" {
        let on = ns.sysctl_ints(path, [0]) != [0];
        ns.with(|s| s.iface.point_to_urgent(on));
    }
    if path == "ipv4/tcp_rfc1337" {
        let on = ns.sysctl_ints(path, [0]) != [0];
        ns.with(|s| s.iface.keep_from_reset(on));
    }
    if path == "ipv4/tcp_window_scaling" {
        let on = ns.sysctl_ints(path, [1]) != [0];
        ns.with(|s| s.set_win_scaling(on));
    }
    if path == "ipv4/tcp_timestamps" {
        ns.with(|s| {
            let on = ns.sysctl_ints(path, [1]) != [0];
            s.set_stamps(on);
        });
    }
    Ok(())
}

/// The entries `check` looks at.
const CHECKED: [&str; 4] = [
    "ipv4/ip_local_port_range",
    "ipv4/ip_unprivileged_port_start",
    "ipv4/ping_group_range",
    "core/somaxconn",
];

/// Linux's checks on the settings that take effect; the new fields.
fn check(path: &str, mut v: Vec<i64>) -> KResult<Vec<i64>> {
    let ns = crate::net::current();
    let within = |v: &[i64], lo: i64, hi: i64| v.iter().all(|x| (lo..=hi).contains(x));
    match path {
        "ipv4/ip_local_port_range" => {
            if !within(&v, 1, 65535) || v[1] < v[0] || v[0] < ns.prot_sock() as i64 {
                return Err(EINVAL);
            }
        }
        "ipv4/ip_unprivileged_port_start" => {
            let low = ns.sysctl_ints("ipv4/ip_local_port_range", [32768, 60999])[0];
            if !within(&v, 0, 65535) || low < v[0] {
                return Err(EINVAL);
            }
        }
        "ipv4/ping_group_range" => {
            if !within(&v, 0, u32::MAX as i64 - 1) {
                return Err(EINVAL);
            }
            if v[1] < v[0] {
                v = alloc::vec![1, 0];
            }
        }
        "core/somaxconn" if !within(&v, 0, i32::MAX as i64) => return Err(EINVAL),
        _ => {}
    }
    Ok(v)
}

const MS_MOST: i128 = 18446744071562067967;

/// The values a net number entry takes, as Linux 7.0's handlers check them
/// (as sysctl_range; bisected on the reference kernel with lo and eth0).
/// An interface's ipv6 mtu runs from IPV6_MIN_MTU to the link's MTU.
fn range(path: &str) -> (i128, i128, bool) {
    const I: i128 = i32::MAX as i128;
    const U: i128 = u32::MAX as i128;
    const UL: i128 = u64::MAX as i128;
    let p: Vec<&str> = path.split('/').collect();
    let (dev, key) = match p.as_slice() {
        [f, k @ ("conf" | "neigh"), d, rest @ ..] if !rest.is_empty() => {
            (*d, format!("{f}/{k}/*/{}", rest.join("/")))
        }
        _ => ("", path.to_string()),
    };
    match key.as_str() {
        "ipv6/conf/*/mtu" => {
            let hi = links()
                .iter()
                .find(|l| l.0 == dev)
                .map_or(I, |l| l.1 as i128);
            (1280, hi, false)
        }
        "ipv6/conf/*/addr_gen_mode" => (0, if dev == "lo" { 1 } else { 3 }, false),
        "core/txq_reselection_ms"
        | "ipv4/icmp_ratelimit"
        | "ipv4/neigh/*/base_reachable_time_ms"
        | "ipv4/neigh/*/retrans_time_ms"
        | "ipv4/route/gc_min_interval_ms"
        | "ipv4/tcp_invalid_ratelimit"
        | "ipv6/conf/*/mldv1_unsolicited_report_interval"
        | "ipv6/conf/*/mldv2_unsolicited_report_interval"
        | "ipv6/icmp/ratelimit"
        | "ipv6/neigh/*/base_reachable_time_ms"
        | "ipv6/neigh/*/retrans_time_ms"
        | "ipv6/route/gc_min_interval_ms" => (-(1i128 << 63) - 1, MS_MOST, false),
        "ipv4/neigh/*/anycast_delay"
        | "ipv4/neigh/*/locktime"
        | "ipv4/neigh/*/proxy_delay"
        | "ipv4/neigh/*/retrans_time"
        | "ipv6/neigh/*/anycast_delay"
        | "ipv6/neigh/*/locktime"
        | "ipv6/neigh/*/proxy_delay" => (-(I / 10), I / 10, false),
        "core/message_cost"
        | "ipv4/inet_peer_maxttl"
        | "ipv4/inet_peer_minttl"
        | "ipv4/ipfrag_secret_interval"
        | "ipv4/ipfrag_time"
        | "ipv4/neigh/*/base_reachable_time"
        | "ipv4/neigh/*/delay_first_probe_time"
        | "ipv4/neigh/*/gc_interval"
        | "ipv4/neigh/*/gc_stale_time"
        | "ipv4/route/gc_interval"
        | "ipv4/route/gc_min_interval"
        | "ipv4/route/gc_timeout"
        | "ipv4/route/mtu_expires"
        | "ipv4/tcp_fin_timeout"
        | "ipv4/tcp_keepalive_intvl"
        | "ipv4/tcp_keepalive_time"
        | "ipv6/conf/*/router_probe_interval"
        | "ipv6/conf/*/router_solicitation_delay"
        | "ipv6/conf/*/router_solicitation_interval"
        | "ipv6/conf/*/router_solicitation_max_interval"
        | "ipv6/idgen_delay"
        | "ipv6/ip6frag_secret_interval"
        | "ipv6/ip6frag_time"
        | "ipv6/neigh/*/base_reachable_time"
        | "ipv6/neigh/*/delay_first_probe_time"
        | "ipv6/neigh/*/gc_interval"
        | "ipv6/neigh/*/gc_stale_time"
        | "ipv6/route/gc_interval"
        | "ipv6/route/gc_min_interval"
        | "ipv6/route/gc_timeout"
        | "ipv6/route/mtu_expires"
        | "mptcp/add_addr_timeout"
        | "mptcp/close_timeout" => (-(I / 1000), I / 1000, false),
        "ipv4/tcp_adv_win_scale" => (-31, 31, false),
        "ipv6/conf/*/router_solicitations" => (-1, I, false),
        "core/bpf_jit_kallsyms"
        | "core/bypass_prot_mem"
        | "core/high_order_alloc_disable"
        | "core/tstamp_allow_data"
        | "core/txrehash"
        | "ipv4/fib_multipath_use_neigh"
        | "ipv4/icmp_echo_enable_probe"
        | "ipv4/icmp_echo_ignore_all"
        | "ipv4/icmp_echo_ignore_broadcasts"
        | "ipv4/icmp_errors_extension_mask"
        | "ipv4/icmp_errors_use_inbound_ifaddr"
        | "ipv4/icmp_ignore_bogus_error_responses"
        | "ipv4/ip_autobind_reuse"
        | "ipv4/ip_forward_update_priority"
        | "ipv4/nexthop_compat_mode"
        | "ipv4/raw_l3mdev_accept"
        | "ipv4/tcp_autocorking"
        | "ipv4/tcp_backlog_ack_defer"
        | "ipv4/tcp_ecn_fallback"
        | "ipv4/tcp_l3mdev_accept"
        | "ipv4/tcp_migrate_req"
        | "ipv4/tcp_no_ssthresh_metrics_save"
        | "ipv4/tcp_plb_enabled"
        | "ipv4/tcp_reflect_tos"
        | "ipv4/tcp_shrink_window"
        | "ipv4/udp_l3mdev_accept"
        | "ipv6/conf/*/force_forwarding"
        | "ipv6/conf/*/ioam6_enabled"
        | "ipv6/conf/*/ndisc_evict_nocarrier"
        | "ipv6/conf/*/ra_honor_pio_life"
        | "ipv6/conf/*/ra_honor_pio_pflag"
        | "ipv6/conf/*/rpl_seg_enabled"
        | "ipv6/icmp/error_anycast_as_unicast"
        | "ipv6/icmp/errors_extension_mask"
        | "ipv6/route/skip_notify_on_dev_down"
        | "mptcp/allow_join_initial_addr_port"
        | "mptcp/checksum_enabled"
        | "mptcp/enabled"
        | "mptcp/pm_type"
        | "netfilter/nf_hooks_lwtunnel" => (0, 1, false),
        "core/bpf_jit_harden"
        | "core/fb_tunnels_only_for_init_net"
        | "ipv4/fib_notify_on_flag_change"
        | "ipv4/tcp_tw_reuse"
        | "ipv6/conf/*/accept_untracked_na"
        | "ipv6/fib_notify_on_flag_change" => (0, 2, false),
        "core/devconf_inherit_init_net"
        | "core/flow_limit_cpu_bitmap"
        | "core/rps_default_mask"
        | "ipv4/fib_multipath_hash_policy"
        | "ipv4/tcp_ecn_option"
        | "ipv4/tcp_ecn_option_beacon"
        | "ipv6/auto_flowlabels"
        | "ipv6/fib_multipath_hash_policy" => (0, 3, false),
        "ipv4/tcp_early_retrans" => (0, 4, false),
        "ipv4/tcp_ecn" => (0, 5, false),
        "ipv6/flowlabel_reflect" => (0, 7, false),
        "ipv4/tcp_app_win"
        | "ipv4/tcp_plb_idle_rehash_rounds"
        | "ipv4/tcp_plb_rehash_rounds"
        | "ipv4/tcp_tso_rtt_log" => (0, 31, false),
        "ipv4/tcp_syn_linear_timeouts" => (0, 127, false),
        "ipv4/fwmark_reflect"
        | "ipv4/igmp_link_local_mcast_reports"
        | "ipv4/ip_dynaddr"
        | "ipv4/ip_early_demux"
        | "ipv4/ip_forward_use_pmtu"
        | "ipv4/ip_no_pmtu_disc"
        | "ipv4/ip_nonlocal_bind"
        | "ipv4/tcp_abort_on_overflow"
        | "ipv4/tcp_comp_sack_nr"
        | "ipv4/tcp_dsack"
        | "ipv4/tcp_early_demux"
        | "ipv4/tcp_fack"
        | "ipv4/tcp_frto"
        | "ipv4/tcp_fwmark_accept"
        | "ipv4/tcp_keepalive_probes"
        | "ipv4/tcp_moderate_rcvbuf"
        | "ipv4/tcp_mtu_probing"
        | "ipv4/tcp_no_metrics_save"
        | "ipv4/tcp_orphan_retries"
        | "ipv4/tcp_plb_suspend_rto_sec"
        | "ipv4/tcp_recovery"
        | "ipv4/tcp_retrans_collapse"
        | "ipv4/tcp_retries1"
        | "ipv4/tcp_retries2"
        | "ipv4/tcp_rfc1337"
        | "ipv4/tcp_sack"
        | "ipv4/tcp_slow_start_after_idle"
        | "ipv4/tcp_stdurg"
        | "ipv4/tcp_synack_retries"
        | "ipv4/tcp_syncookies"
        | "ipv4/tcp_thin_linear_timeouts"
        | "ipv4/tcp_timestamps"
        | "ipv4/tcp_tso_win_divisor"
        | "ipv4/tcp_window_scaling"
        | "ipv4/tcp_workaround_signed_windows"
        | "ipv4/udp_early_demux"
        | "ipv6/anycast_src_echo_reply"
        | "ipv6/bindv6only"
        | "ipv6/conf/*/ndisc_tclass"
        | "ipv6/flowlabel_consistency"
        | "ipv6/flowlabel_state_ranges"
        | "ipv6/fwmark_reflect"
        | "ipv6/icmp/echo_ignore_all"
        | "ipv6/icmp/echo_ignore_anycast"
        | "ipv6/icmp/echo_ignore_multicast"
        | "ipv6/ip_nonlocal_bind"
        | "mptcp/syn_retrans_before_tcp_fallback" => (0, 255, true),
        "ipv4/tcp_plb_cong_thresh" => (0, 256, false),
        "ipv4/tcp_pacing_ca_ratio" | "ipv4/tcp_pacing_ss_ratio" => (0, 1000, false),
        "ipv4/ip_unprivileged_port_start" => (0, 32768, false),
        "ipv6/conf/*/ioam6_id" => (0, 65535, false),
        "ipv4/udp_child_hash_entries" => (0, 65536, false),
        "ipv4/tcp_min_rtt_wlen" => (0, 86400, false),
        "ipv4/neigh/*/unres_qlen" | "ipv6/neigh/*/unres_qlen" => (0, 1027504, false),
        "ipv4/ipfrag_low_thresh" | "ipv6/ip6frag_low_thresh" => (0, 4194304, false),
        "ipv4/tcp_probe_interval" => (0, 4294967, false),
        "ipv6/ioam6_id" => (0, 16777215, false),
        "ipv4/tcp_child_ehash_entries" => (0, 16777216, false),
        "core/rps_sock_flow_entries" => (0, 268435456, false),
        "core/busy_poll"
        | "core/busy_read"
        | "core/optmem_max"
        | "core/skb_defer_max"
        | "core/somaxconn"
        | "ipv4/icmp_msgs_burst"
        | "ipv4/icmp_msgs_per_sec"
        | "ipv4/ipfrag_max_dist"
        | "ipv4/neigh/*/app_solicit"
        | "ipv4/neigh/*/gc_thresh1"
        | "ipv4/neigh/*/gc_thresh2"
        | "ipv4/neigh/*/gc_thresh3"
        | "ipv4/neigh/*/mcast_resolicit"
        | "ipv4/neigh/*/mcast_solicit"
        | "ipv4/neigh/*/proxy_qlen"
        | "ipv4/neigh/*/ucast_solicit"
        | "ipv4/neigh/*/unres_qlen_bytes"
        | "ipv4/tcp_fastopen_blackhole_timeout_sec"
        | "ipv4/tcp_rcvbuf_low_rtt"
        | "ipv6/neigh/*/app_solicit"
        | "ipv6/neigh/*/gc_thresh1"
        | "ipv6/neigh/*/gc_thresh2"
        | "ipv6/neigh/*/gc_thresh3"
        | "ipv6/neigh/*/mcast_resolicit"
        | "ipv6/neigh/*/mcast_solicit"
        | "ipv6/neigh/*/proxy_qlen"
        | "ipv6/neigh/*/ucast_solicit"
        | "ipv6/neigh/*/unres_qlen_bytes"
        | "mptcp/blackhole_timeout"
        | "unix/max_dgram_qlen" => (0, I, false),
        "core/xfrm_aevent_etime"
        | "core/xfrm_aevent_rseqth"
        | "ipv4/fib_multipath_hash_seed"
        | "ipv4/tcp_notsent_lowat"
        | "ipv6/conf/*/ioam6_id_wide"
        | "mptcp/stale_loss_cnt" => (0, U, true),
        "ipv6/ioam6_id_wide" => (0, 72057594037927935, true),
        "ipv4/tcp_comp_sack_delay_ns" | "ipv4/tcp_comp_sack_slack_ns" => (0, UL, true),
        "core/bpf_jit_enable" => (1, 1, false),
        "core/max_skb_frags" => (1, 17, false),
        "ipv4/tcp_syn_retries" => (1, 127, false),
        "ipv4/ip_default_ttl"
        | "ipv4/tcp_min_tso_segs"
        | "ipv4/tcp_pingpong_thresh"
        | "ipv6/conf/*/hop_limit" => (1, 255, false),
        "ipv4/tcp_reordering" => (1, 300, false),
        "ipv4/tcp_comp_sack_rtt_percent" => (1, 1000, false),
        "core/netdev_unregister_timeout_secs" => (1, 3600, false),
        "ipv4/fib_multipath_hash_fields" | "ipv6/fib_multipath_hash_fields" => (1, 4095, false),
        "ipv4/tcp_tw_reuse_delay" => (1, 60000, false),
        "core/bpf_jit_limit" => (1, 1056964608, false),
        "core/dev_weight"
        | "core/dev_weight_rx_bias"
        | "core/dev_weight_tx_bias"
        | "core/gro_normal_batch"
        | "ipv4/igmp_qrv"
        | "ipv4/tcp_max_reordering"
        | "ipv4/tcp_rto_min_us"
        | "ipv4/udp_rmem_min"
        | "ipv4/udp_wmem_min"
        | "ipv6/mld_qrv" => (1, I, false),
        "ipv6/conf/*/ra_defrtr_metric" => (1, U, true),
        "ipv4/neigh/*/interval_probe_time_ms" | "ipv6/neigh/*/interval_probe_time_ms" => {
            (1, 18442240474168581120, true)
        }
        "ipv4/tcp_min_snd_mss" | "ipv4/tcp_mtu_probe_floor" => (48, 65535, false),
        "ipv4/route/min_pmtu" => (68, I, false),
        "core/mem_pcpu_rsv" => (256, I, false),
        "ipv4/tcp_rto_max_ms" => (1000, 120000, false),
        "core/netdev_budget_usecs" => (2000, I, false),
        "core/rmem_default" | "core/rmem_max" => (2304, I, false),
        "core/flow_limit_table_len" => (4096, 4096, false),
        "core/wmem_default" | "core/wmem_max" => (4608, I, false),
        "ipv4/fib_sync_mem" => (65536, 67108864, false),
        "ipv4/ipfrag_high_thresh" | "ipv6/ip6frag_high_thresh" => (3145728, UL, true),
        "ipv4/ping_group_range" => (0, U, true),
        "ipv4/tcp_mem" | "ipv4/udp_mem" => (0, UL, true),
        "ipv4/tcp_rmem" => (4096, I, false),
        "ipv4/tcp_wmem" => (1, I, false),
        _ => (-I - 1, I, false),
    }
}

/// What `v` is to an entry in milliseconds: it only has 32 bits
/// (msecs_to_jiffies).
fn milliseconds(path: &str, v: i128) -> Option<i128> {
    let probe = path.ends_with("/interval_probe_time_ms");
    let other = range(path).1 == MS_MOST;
    if !probe && !other {
        return Some(v);
    }
    let ms = (v.unsigned_abs() as u32 as i128) * v.signum();
    let ok = match probe {
        true => (1..=86_400_000).contains(&ms),
        false => ms.abs() <= i32::MAX as i128,
    };
    ok.then_some(ms)
}

/// The value of neighbour setting `key` in `ns`.
pub fn neigh_conf(ns: &crate::net::NetNs, fam: &str, dev: &str, key: &str) -> i64 {
    let table = dev_table(fam, "neigh").unwrap_or(&[]);
    let def = table.iter().find(|e| e.0 == key).map_or("0", |e| e.2);
    let def = def.parse().unwrap_or(0);
    ns.sysctl_ints(&format!("{fam}/neigh/{dev}/{key}"), [def])[0]
}

/// The writer of a net number entry: Linux's parse and range
/// (sysctl_nums), the checks between values (check), and the entries
/// Linux moves along (store).
fn numbers(path: String, mode: u32, def: String) -> Option<super::PutLen> {
    if mode & 0o222 == 0 || mode & 0o444 == 0 || !numeric(&def) {
        return None;
    }
    Some(Box::new(move |off, b| {
        if off != 0 {
            return Ok(b.len());
        }
        let mut cur: Vec<i128> = value(&path, &def)
            .split_whitespace()
            .map(|x| x.parse().unwrap_or(0))
            .collect();
        let (vals, used, bad) = super::sysctl_nums(b, cur.len(), range(&path))?;
        let checked = CHECKED.contains(&path.as_str());
        // The checked entries are parsed into a copy (ipv4_local_port_range
        // and kin): a bad value keeps none of the write.
        if bad && checked {
            return Err(EINVAL);
        }
        for (k, v) in vals.into_iter().enumerate() {
            cur[k] = milliseconds(&path, v).ok_or(EINVAL)?;
        }
        // check's entries hold ints and gids, which fit an i64.
        if checked {
            let v = check(&path, cur.iter().map(|&x| x as i64).collect())?;
            cur = v.into_iter().map(i128::from).collect();
        }
        let s: Vec<String> = cur.iter().map(|v| format!("{v}")).collect();
        store(&path, s.join(" "))?;
        if bad { Err(EINVAL) } else { Ok(used) }
    }))
}

fn file(path: String, mode: u32, def: String) -> Arc<dyn Node> {
    let (p1, d1) = (path.clone(), def.clone());
    let (path2, def2) = (path.clone(), def.clone());
    // A string entry by its default (numbers otherwise), for write
    // positions.
    let string = !numeric(&def);
    Arc::new(Sysctl {
        ino: ino_of(&path),
        string,
        empty: false,
        mode,
        get: Arc::new(move || {
            if mode & 0o444 == 0 {
                return Ok(Vec::new());
            }
            let v = value(&p1, &d1);
            // An IPv6 stable_secret reads as EIO until one is set.
            if p1.ends_with("/stable_secret") && v.is_empty() {
                return Err(EIO);
            }
            // Integers are tab-separated, as Linux prints them.
            let v = if numeric(&v) {
                v.split_whitespace().collect::<Vec<_>>().join("\t")
            } else {
                v
            };
            Ok(format!("{v}\n").into_bytes())
        }),
        put: Box::new(move |b| {
            if mode & 0o222 == 0 {
                return Err(EACCES);
            }
            if mode & 0o444 == 0 {
                // route/flush: any write flushes the (empty) route cache.
                return Ok(());
            }
            let t = core::str::from_utf8(b).map_err(|_| EINVAL)?.trim();
            let new = if numeric(&def) {
                // As many integers as the default has; fewer leave the
                // rest as they were.
                let mut cur: Vec<i64> = value(&path, &def)
                    .split_whitespace()
                    .map(|x| x.parse().unwrap_or(0))
                    .collect();
                let vals: Vec<&str> = t.split_whitespace().collect();
                if vals.is_empty() || vals.len() > cur.len() {
                    return Err(EINVAL);
                }
                for (i, x) in vals.iter().enumerate() {
                    cur[i] = x.parse().map_err(|_| EINVAL)?;
                }
                let cur = check(&path, cur)?;
                cur.iter()
                    .map(|x| format!("{x}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            } else {
                if path.ends_with("/stable_secret") {
                    // An IPv6 address, printed in full (%pI6).
                    let a: core::net::Ipv6Addr = t.parse().map_err(|_| EINVAL)?;
                    let g = a.segments().map(|x| format!("{x:04x}"));
                    let v = g.join(":");
                    crate::net::current().sysctl.lock().insert(path.clone(), v);
                    return Ok(());
                }
                match path.as_str() {
                    "ipv4/tcp_congestion_control" if !["reno", "cubic"].contains(&t) => {
                        return Err(ENOENT);
                    }
                    "ipv4/tcp_allowed_congestion_control"
                        if t.split_whitespace()
                            .any(|x| !["reno", "cubic"].contains(&x)) =>
                    {
                        return Err(ENOENT);
                    }
                    _ => {}
                }
                t.to_string()
            };
            store(&path, new)?;
            Ok(())
        }),
        put_len: numbers(path2, mode, def2),
    })
}

/// The directory /proc/sys/net/`path` ("" for /proc/sys/net itself).
pub(super) fn dir(path: String) -> Arc<dyn Node> {
    let p2 = path.clone();
    let full = if path.is_empty() {
        "net".to_string()
    } else {
        format!("net/{path}")
    };
    Arc::new(Dir {
        order: DirOrder::Name,
        ino: ino_of(&full),
        mode: 0o555,
        owner: None,
        count_subdirs: false,
        self_access: false,
        sized: false,
        parent: None,
        own: None,
        of: None,
        root: None,
        list: Arc::new(move || children(&path)),
        get: Arc::new(move |n| {
            let sub = if p2.is_empty() {
                n.to_string()
            } else {
                format!("{p2}/{n}")
            };
            if let Some((mode, def)) = entry(&sub) {
                return Ok(file(sub, mode, def));
            }
            if is_dir(&sub) {
                return Ok(dir(sub));
            }
            Err(ENOENT)
        }),
    })
}
