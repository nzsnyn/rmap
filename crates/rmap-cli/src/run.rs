//! Orchestration: expand targets, scan them, render and save output.

use std::net::IpAddr;

use rmap_core::{ScanResult, TargetSpec};
use rmap_scan::{connect_scan_shared, ScanConfig};

use crate::cli::Args;
use crate::output::{to_json, to_xml, write_to_file, NormalOutput, ScanOutput};

/// What one scan run produced.
#[derive(Debug)]
pub struct ScanRun {
    pub results: Vec<ScanResult>,
    pub normal: String,
    pub json: String,
    pub xml: String,
}

/// Resolve a target spec into addresses. Hostnames are resolved with the
/// system resolver; CIDR blocks are expanded (capped for safety).
pub async fn resolve_targets(targets: &[TargetSpec]) -> anyhow::Result<Vec<IpAddr>> {
    resolve_targets_family(targets, None).await
}

/// Like [`resolve_targets`], keeping only one address family when `family`
/// is `Some(true)` (IPv4) or `Some(false)` (IPv6).
pub async fn resolve_targets_family(
    targets: &[TargetSpec],
    family: Option<bool>,
) -> anyhow::Result<Vec<IpAddr>> {
    /// Never expand more than this many hosts from one invocation.
    const MAX_HOSTS: u64 = 65536;

    let keep = |ip: &IpAddr| match family {
        None => true,
        Some(want_v4) => ip.is_ipv4() == want_v4,
    };
    let mut out: Vec<IpAddr> = Vec::new();
    for t in targets {
        match t {
            TargetSpec::Ip(ip) if keep(ip) => out.push(*ip),
            TargetSpec::Ip(_) => {}
            TargetSpec::Cidr { base, .. } => {
                if !keep(base) {
                    continue;
                }
                let Some(n) = t.len() else {
                    anyhow::bail!("target {t:?} is too large to expand; use a smaller block");
                };
                if n > MAX_HOSTS {
                    anyhow::bail!(
                        "target {t:?} expands to {n}+ hosts, more than the {MAX_HOSTS} limit; split it first"
                    );
                }
                out.extend(t.hosts().filter(keep));
            }
            TargetSpec::Hostname(h) => {
                let addrs: Vec<IpAddr> = tokio::net::lookup_host((h.as_str(), 0))
                    .await?
                    .map(|s| s.ip())
                    .collect();
                if addrs.is_empty() {
                    anyhow::bail!("could not resolve hostname: {h}");
                }
                out.extend(addrs.into_iter().filter(keep));
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// A free local TCP port, used as the source port of a SYN scan.
fn ephemeral_port() -> anyhow::Result<u16> {
    let sock = std::net::TcpListener::bind("0.0.0.0:0")?;
    let port = sock.local_addr()?.port();
    drop(sock);
    Ok(port)
}

/// Read a target list: one target per line, `#` starts a comment.
fn read_target_list(path: &std::path::Path) -> anyhow::Result<Vec<TargetSpec>> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?;
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let t: TargetSpec = line
            .parse()
            .map_err(|e| anyhow::anyhow!("{}:{}: {e}", path.display(), n + 1))?;
        out.push(t);
    }
    Ok(out)
}

/// What an `--exclude` entry covers.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Excluded {
    Ip(IpAddr),
    Block { base: IpAddr, prefix: u8 },
}

impl Excluded {
    fn contains(&self, ip: &IpAddr) -> bool {
        match self {
            Excluded::Ip(one) => one == ip,
            Excluded::Block { base, prefix } => {
                prefix_of(ip) >= *prefix && same_block(base, ip, *prefix)
            }
        }
    }
}

fn prefix_of(ip: &IpAddr) -> u8 {
    if ip.is_ipv4() {
        32
    } else {
        128
    }
}

/// Whether `ip` sits in the `prefix`-sized network of `base` (same family).
fn same_block(base: &IpAddr, ip: &IpAddr, prefix: u8) -> bool {
    match (base, ip) {
        (IpAddr::V4(b), IpAddr::V4(i)) => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            u32::from(*b) & mask == u32::from(*i) & mask
        }
        (IpAddr::V6(b), IpAddr::V6(i)) => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            u128::from(*b) & mask == u128::from(*i) & mask
        }
        _ => false,
    }
}

/// Exclusions may be addresses, CIDR blocks or hostnames; hostnames are
/// resolved once here.
async fn exclusion_set(specs: &[TargetSpec]) -> anyhow::Result<Vec<Excluded>> {
    let mut out = Vec::new();
    for spec in specs {
        match spec {
            TargetSpec::Ip(ip) => out.push(Excluded::Ip(*ip)),
            TargetSpec::Cidr { base, prefix } => out.push(Excluded::Block {
                base: *base,
                prefix: *prefix,
            }),
            TargetSpec::Hostname(_) => {
                for ip in resolve_targets(std::slice::from_ref(spec)).await? {
                    out.push(Excluded::Ip(ip));
                }
            }
        }
    }
    Ok(out)
}

/// `requested`, capped by the soft file-descriptor limit: every probe in
/// flight holds one socket, and going past the limit turns real results into
/// `local-error` rows.
fn effective_concurrency(requested: usize) -> usize {
    #[cfg(unix)]
    {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit only writes into the struct passed to it.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } == 0 {
            // Leave room for stdio, the resolver and the runtime's own files.
            const RESERVE: usize = 16;
            let usable = (lim.rlim_cur as usize).saturating_sub(RESERVE);
            return requested.min(usable).max(1);
        }
    }
    requested.max(1)
}

/// Run the scan described by `args` and build its output.
pub async fn run_scan(args: &Args) -> anyhow::Result<ScanRun> {
    let syn = match args.scan_type.as_deref() {
        None | Some("T") => false,
        Some("S") => true,
        Some(other) => {
            anyhow::bail!("unsupported scan type -s{other}: use -sT (connect) or -sS (SYN)")
        }
    };
    let mut targets = args.targets.clone();
    if let Some(path) = &args.input_list {
        targets.extend(read_target_list(path)?);
    }
    let excluded = exclusion_set(&args.exclude).await?;
    let family = if args.ipv4 {
        Some(true)
    } else if args.ipv6 {
        Some(false)
    } else {
        None
    };
    let hosts = resolve_targets_family(&targets, family)
        .await?
        .into_iter()
        .filter(|h| !excluded.iter().any(|e| e.contains(h)))
        .collect::<Vec<_>>();
    if let Some(want_v4) = family {
        if hosts.is_empty() {
            anyhow::bail!(
                "no {} addresses in the targets ({} was given)",
                if want_v4 { "IPv4" } else { "IPv6" },
                if want_v4 { "-4" } else { "-6" }
            );
        }
    }
    let ports = args.resolved_ports();
    let concurrency = effective_concurrency(args.concurrency);

    // A SYN scan needs a raw socket. Without one it falls back to a connect
    // scan (as RustScan does) instead of failing the whole run.
    let syn = syn && rmap_scan::syn_scan_available();
    if args.scan_type.as_deref() == Some("S") && !syn {
        eprintln!("warning: no raw socket (root or CAP_NET_RAW), running a connect scan");
    }
    // Two scans on one machine must not share a source port, or one would
    // steal the other's replies.
    let src_port = ephemeral_port()?;

    let mut results: Vec<ScanResult> = Vec::new();
    // One limiter for the whole run: hosts scan concurrently, but the total
    // number of in-flight probes never exceeds --max-concurrency.
    let limiter = std::sync::Arc::new(tokio::sync::Semaphore::new(concurrency));
    let mut tasks = tokio::task::JoinSet::new();
    for host in hosts {
        let ports = ports.clone();
        if syn {
            let timeout = args.timeout();
            let limiter = limiter.clone();
            tasks.spawn(async move {
                match rmap_scan::syn_scan(
                    host,
                    &ports.iter().collect::<Vec<_>>(),
                    timeout,
                    src_port,
                    limiter.clone(),
                )
                .await
                {
                    Ok(rows) => rows,
                    Err(e) => {
                        eprintln!("warning: SYN scan of {host} failed ({e}); connect scan instead");
                        // The limiter is shared, so the fallback keeps the
                        // run-wide concurrency limit.
                        connect_scan_shared(
                            ScanConfig::new(host, ports)
                                .with_timeout(timeout)
                                .with_concurrency(concurrency)
                                .with_closed(false),
                            limiter,
                        )
                        .await
                    }
                }
            });
        } else {
            let config = ScanConfig::new(host, ports)
                .with_timeout(args.timeout())
                .with_concurrency(concurrency)
                .with_closed(args.verbose || args.reason);
            let limiter = limiter.clone();
            tasks.spawn(async move { connect_scan_shared(config, limiter).await });
        }
    }
    while let Some(res) = tasks.join_next().await {
        results.extend(res?);
    }
    results.sort_unstable_by_key(|r| (r.target, r.port));

    let normal = NormalOutput {
        show_reason: args.reason,
        show_all: args.verbose || args.reason,
    }
    .render(&results);
    let json = to_json(&results);
    let xml = to_xml(&results);

    if let Some(path) = &args.normal_output {
        write_to_file(path, &normal)?;
    }
    if let Some(path) = &args.json_output {
        write_to_file(path, &json)?;
    }
    if let Some(path) = &args.xml_output {
        write_to_file(path, &xml)?;
    }

    Ok(ScanRun {
        results,
        normal,
        json,
        xml,
    })
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrency_is_at_least_one_and_never_above_the_request() {
        assert_eq!(effective_concurrency(0).max(1), 1);
        let n = effective_concurrency(1_000_000);
        assert!(n >= 1);
        // On unix the soft limit caps it unless the limit is huge.
        #[cfg(unix)]
        assert!(n <= 1_000_000);
    }

    #[test]
    fn exclusion_matches_single_addresses_and_blocks() {
        let one = Excluded::Ip("127.0.0.1".parse().unwrap());
        assert!(one.contains(&"127.0.0.1".parse().unwrap()));
        assert!(!one.contains(&"127.0.0.2".parse().unwrap()));

        let block = Excluded::Block {
            base: "10.0.0.0".parse().unwrap(),
            prefix: 8,
        };
        assert!(block.contains(&"10.200.3.4".parse().unwrap()));
        assert!(!block.contains(&"11.0.0.1".parse().unwrap()));
        // A family mismatch is never a match.
        assert!(!block.contains(&"::1".parse().unwrap()));
    }

    #[tokio::test]
    async fn target_list_skips_blanks_and_comments() {
        let dir = std::env::temp_dir().join(format!("rmap-list-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("targets.txt");
        std::fs::write(
            &path,
            "# scanned range\n10.0.0.0/30  # two hosts\n\n127.0.0.1\n",
        )
        .unwrap();
        let targets = read_target_list(&path).unwrap();
        assert_eq!(targets.len(), 2);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn cidr_is_expanded_and_duplicates_removed() {
        let ipv4: TargetSpec = "10.0.0.0/30".parse().unwrap();
        let one: TargetSpec = "10.0.0.1".parse().unwrap();
        let hosts = resolve_targets(&[ipv4, one]).await.unwrap();
        assert_eq!(
            hosts,
            vec![
                "10.0.0.1".parse::<IpAddr>().unwrap(),
                "10.0.0.2".parse::<IpAddr>().unwrap()
            ]
        );
    }

    #[tokio::test]
    async fn huge_cidr_is_an_error() {
        let t: TargetSpec = "2001:db8::/32".parse().unwrap();
        let err = resolve_targets(&[t]).await.unwrap_err().to_string();
        assert!(err.contains("too large to expand"), "{err}");
    }

    #[tokio::test]
    async fn cidr_over_the_host_cap_is_an_error() {
        let t: TargetSpec = "10.0.0.0/8".parse().unwrap();
        let err = resolve_targets(&[t]).await.unwrap_err().to_string();
        assert!(err.contains("more than the 65536 limit"), "{err}");
    }
}
