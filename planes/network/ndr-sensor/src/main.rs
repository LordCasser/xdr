//! `xdr-ndr-sensor` CLI entrypoint supporting deterministic offline
//! `replay --pcap` and live passive daemon mode.

use std::path::PathBuf;
use std::process::ExitCode;

use xdr_ndr_sensor::config::SensorConfig;
use xdr_ndr_sensor::forensics::{CarvedVault, ForensicsManager, PcapRing, UploadSecurityPolicy};
use xdr_ndr_sensor::pipeline::{replay_pcap_file, run_daemon};

fn print_usage() {
    eprintln!(
        "xdr-ndr-sensor {}\n\
         Pure passive read-only network intrusion detection sensor (Apache-2.0)\n\n\
         USAGE:\n\
           xdr-ndr-sensor replay --pcap <path> [--policy <path>] [--out <jsonl-path>] [--seed <u16>] [--data-dir <dir>]\n\
           xdr-ndr-sensor [daemon] [--interface <iface>] [--pcap-loop <path>] [--workers <n>] [--data-dir <dir>]\n\
           xdr-ndr-sensor version\n",
        env!("CARGO_PKG_VERSION")
    );
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args
        .first()
        .is_some_and(|a| a == "-h" || a == "--help" || a == "help")
    {
        print_usage();
        return ExitCode::SUCCESS;
    }

    if args
        .first()
        .is_some_and(|a| a == "version" || a == "--version" || a == "-V")
    {
        println!("xdr-ndr-sensor {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    if args.first().is_some_and(|a| a == "replay") {
        return match run_replay_cli(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let daemon_args = if args.first().is_some_and(|a| a == "daemon") {
        &args[1..]
    } else {
        &args[..]
    };

    match run_daemon_cli(daemon_args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_replay_cli(args: &[String]) -> Result<(), String> {
    let mut pcap_path: Option<PathBuf> = None;
    let mut policy_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut seed: u16 = xdr_proto::topology::try_community_id_seed_from_env()?;
    let mut data_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pcap" => {
                i += 1;
                pcap_path = Some(PathBuf::from(
                    args.get(i).ok_or("--pcap requires a file path")?,
                ));
            }
            "--policy" => {
                i += 1;
                policy_path = Some(PathBuf::from(
                    args.get(i).ok_or("--policy requires a file path")?,
                ));
            }
            "--out" => {
                i += 1;
                out_path = Some(PathBuf::from(
                    args.get(i).ok_or("--out requires a file path or `-`")?,
                ));
            }
            "--seed" => {
                i += 1;
                let raw = args.get(i).ok_or("--seed requires a u16 integer")?;
                seed = raw
                    .parse::<u16>()
                    .map_err(|_| format!("invalid --seed u16 value {raw:?}"))?;
            }
            "--data-dir" => {
                i += 1;
                data_dir = Some(PathBuf::from(
                    args.get(i).ok_or("--data-dir requires a directory path")?,
                ));
            }
            other => return Err(format!("unknown replay flag {other:?}")),
        }
        i += 1;
    }

    let pcap = pcap_path.ok_or("replay requires `--pcap <path>`")?;
    let forensics = if let Some(dir) = data_dir {
        let ring = PcapRing::open(&dir.join("pcap-ring"), 64 * 1024 * 1024, 4 * 1024 * 1024)
            .map_err(|e| format!("failed opening replay pcap-ring: {e}"))?;
        let vault = CarvedVault::open(&dir.join("carved"), 64 * 1024 * 1024)
            .map_err(|e| format!("failed opening replay carved vault: {e}"))?;
        Some(
            ForensicsManager::new(
                ring,
                vault,
                dir.join("staging"),
                UploadSecurityPolicy::from_config(false),
            )
            .map_err(|e| format!("failed initializing replay forensics: {e}"))?,
        )
    } else {
        None
    };

    let summary = replay_pcap_file(
        &pcap,
        policy_path.as_deref(),
        out_path.as_deref(),
        seed,
        forensics.as_deref(),
    )?;
    eprintln!(
        "replay complete: packets={} findings={} carved_files={} asset_claims={} events={}",
        summary.packets,
        summary.findings,
        summary.carved_files,
        summary.asset_claims,
        summary.events.len()
    );
    Ok(())
}

async fn run_daemon_cli(args: &[String]) -> Result<(), String> {
    let mut cfg = SensorConfig::from_env()?;
    let mut pcap_loop_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--interface" | "-i" => {
                i += 1;
                cfg.iface = Some(
                    args.get(i)
                        .ok_or("--interface requires a network interface name")?
                        .clone(),
                );
            }
            "--pcap-loop" => {
                i += 1;
                pcap_loop_path = Some(PathBuf::from(
                    args.get(i).ok_or("--pcap-loop requires a file path")?,
                ));
            }
            "--workers" => {
                i += 1;
                let raw = args.get(i).ok_or("--workers requires an integer")?;
                let n: usize = raw
                    .parse()
                    .map_err(|_| format!("invalid --workers value {raw:?}"))?;
                if n == 0 || n > xdr_ndr_sensor::config::MAX_WORKERS {
                    return Err(format!("--workers out of bounds: {n}"));
                }
                cfg.workers = n;
            }
            "--data-dir" => {
                i += 1;
                let dir = PathBuf::from(args.get(i).ok_or("--data-dir requires a directory path")?);
                cfg.set_data_dir(dir);
            }
            other => return Err(format!("unknown daemon flag {other:?}")),
        }
        i += 1;
    }

    run_daemon(cfg, pcap_loop_path).await
}
