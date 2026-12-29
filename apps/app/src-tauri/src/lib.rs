use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sondakit_core::cascade::{CascadeEngine, ProbeExecutor};
use sondakit_core::catalog::default_catalog;
use sondakit_core::diff::RunDiff;
use sondakit_core::{
    CascadeRun, CatalogEntry, DiagnosisStatus, EnvironmentContext, EvidenceItem, FindingSeverity,
    ManagementMode, NetworkAdapterSummary, PowerSource, ProbeResult, ProblemDomain,
    RepairDescriptor, RepairRisk, RunMode, SystemEventEntry,
};
use sondakit_platform::{
    create_platform_adapter, PlatformAdapter, UacSpikeOutcome, UacSpikeStatus,
    WindowsNetworkSnapshot,
};
use sondakit_probes::android_net::{
    evaluate_android_captive, evaluate_android_private_dns, evaluate_android_vpn,
    AndroidCaptiveInput, AndroidPrivateDnsInput, AndroidVpnInput,
};
use sondakit_probes::captive::{run_live_ncsi_probe, CaptivePortalResult};
use sondakit_probes::dns::{
    evaluate_dns_comparison, query_dns_udp, DnsComparisonResult, DNS_TYPE_A, DNS_TYPE_HTTPS,
};
use sondakit_probes::dual_stack::{
    evaluate_ipv6_masking, is_global_ipv6, run_dual_stack_tcp_probe, DualStackResult,
};
use sondakit_probes::extra::{backup_verdict, battery_verdict, run_speed_test, scan_lan};
use sondakit_probes::filters::{
    evaluate_eee_duplex, evaluate_proxy_desync, evaluate_tcp_sockets, evaluate_vpn_kill_switch,
    evaluate_wifi_sticky, WifiStickyInput,
};
use sondakit_probes::ntp::{run_live_sntp_probe, ClockSkewResult, ClockSkewSeverity};
use sondakit_probes::pmtud::{binary_search_path_mtu, PmtudResult};
use sondakit_probes::printer::{
    evaluate_printnightmare, evaluate_usb_printer_suspend, evaluate_windows_printer_path,
    probe_printer_ip, send_raw_test_page, PrinterIpProbeResult, WindowsPrinterAuditInput,
};
use sondakit_probes::system_hw::{
    evaluate_audio_bluetooth, evaluate_bsod_restarts, evaluate_camera_mic, evaluate_disk_and_wu,
    evaluate_fast_startup, evaluate_security_posture, evaluate_slow_boot, evaluate_smart_nvme,
    evaluate_thermal_3_stage, StorageHealthVerdict, WindowsSystemHwSnapshot,
};
use sondakit_probes::toolbox::{
    audit_path_entries, check_smb_445, parse_hosts_overrides, run_connection_quality_probe,
    send_wol_magic_packet,
};
use sondakit_report::{
    build_report_export, parse_imported_report, render_pdf_report, AnonymizeOptions,
    RenderedReportExport, ReportBundle,
};
use sondakit_safety::{
    execute_guarded_repair, execute_guarded_rollback, validate_repair_gate, AuditRecord,
    RepairExecutionOutcome, RollbackEntry,
};
use sondakit_storage::{
    LocalStore, StoragePaths, StoredRunSummary, StoredSnapshotSummary, ToolRunRecord,
};
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_sondakit_android::{
    AndroidEnvironmentSnapshot, AndroidIppDiscoveryResponse, ForegroundServiceResponse,
    PermissionResponse, SettingsPanelResponse, ShareReportResponse, SondakitAndroidExt,
};
use uuid::Uuid;

struct AppState {
    store: Mutex<LocalStore>,
    paths: StoragePaths,
    platform: Box<dyn PlatformAdapter>,
    last_captive_portal_url: Mutex<Option<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Phase1SpikePayload {
    pub sqlite_ok: bool,
    pub sqlite_path: String,
    pub storage_mode: String,
    pub snapshot_count: u64,
    pub network_read_ok: bool,
    pub network_read_note: String,
    pub network_adapters: Vec<NetworkAdapterSummary>,
    pub event_log_read_ok: bool,
    pub event_log_note: String,
    pub recent_events: Vec<SystemEventEntry>,
    pub uac_status: UacSpikeStatus,
    pub android_snapshot: Option<AndroidEnvironmentSnapshot>,
    pub android_bridge_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageStatePayload {
    pub theme: String,
    pub view_mode: String,
    pub storage_mode: String,
    pub db_path: String,
    pub demo_repair_profile: String,
    pub snapshots: Vec<StoredSnapshotSummary>,
    pub runs: Vec<StoredRunSummary>,
    pub tool_runs: Vec<ToolRunRecord>,
    pub audit_log: Vec<AuditRecord>,
    pub rollback_entries: Vec<RollbackEntry>,
}

fn collect_live_environment(
    app: &AppHandle,
    state: &AppState,
) -> Result<(EnvironmentContext, Option<AndroidEnvironmentSnapshot>), String> {
    let mut env = state
        .platform
        .collect_environment(state.paths.mode, state.paths.data_dir.display().to_string())
        .map_err(|e| e.to_string())?;

    let android_snap = app.sondakit_android().get_environment_snapshot().ok();
    if let Some(ref snap) = android_snap {
        env.os_version = format!("Android {} (API {})", snap.android_release, snap.sdk_int);
        env.power.battery_percent = snap.battery_percent;
        env.power.charging = snap.charging;
        env.power.source = match snap.power_source.as_str() {
            "ac" => PowerSource::Ac,
            "battery" => PowerSource::Battery,
            _ => PowerSource::Unknown,
        };
        env.management_mode = if snap.is_work_or_mdm_managed {
            ManagementMode::MdmManaged
        } else {
            ManagementMode::Personal
        };
    }

    Ok((env, android_snap))
}

struct LiveCascadeExecutor<'a> {
    platform: &'a dyn PlatformAdapter,
    android_snap: Option<&'a AndroidEnvironmentSnapshot>,
    adapters: Result<Vec<NetworkAdapterSummary>, String>,
    win_net: Option<WindowsNetworkSnapshot>,
    win_printer: Option<WindowsPrinterAuditInput>,
    win_sys: Option<WindowsSystemHwSnapshot>,
    has_global_ipv6: bool,
    active_mtu: u16,
    system_dns_v4: Option<Ipv4Addr>,
    dual_stack_cell: OnceLock<DualStackResult>,
    ncsi_cell: OnceLock<CaptivePortalResult>,
    pmtud_cell: OnceLock<PmtudResult>,
    dns_cell: OnceLock<DnsComparisonResult>,
    ntp_cell: OnceLock<ClockSkewResult>,
}

impl<'a> LiveCascadeExecutor<'a> {
    fn new(
        platform: &'a dyn PlatformAdapter,
        env: &EnvironmentContext,
        android_snap: Option<&'a AndroidEnvironmentSnapshot>,
    ) -> Self {
        let adapters = platform
            .read_network_interfaces()
            .map_err(|e| e.to_string());
        let recent_events = platform.read_recent_system_events(50).unwrap_or_default();

        let (win_net, has_global_ipv6, active_mtu, system_dns_v4) = match &adapters {
            Ok(list) => {
                let active: Vec<&NetworkAdapterSummary> = list
                    .iter()
                    .filter(|a| a.interface_type != "Loopback" && a.oper_status == "Up")
                    .collect();
                let global_v6 = active
                    .iter()
                    .flat_map(|a| a.ipv6_addresses.iter())
                    .any(|ip| is_global_ipv6(ip));
                let mtu = active
                    .iter()
                    .filter_map(|a| a.mtu)
                    .find(|&m| (576..=9000).contains(&m))
                    .map(|m| m.min(u16::MAX as u32) as u16)
                    .unwrap_or(1500);
                let dns_v4 = active
                    .iter()
                    .flat_map(|a| a.dns_servers.iter())
                    .find_map(|s| s.parse::<Ipv4Addr>().ok());
                let snap = platform
                    .collect_network_diagnostics(env.management_mode, &recent_events, list)
                    .ok();
                (snap, global_v6, mtu, dns_v4)
            }
            Err(_) => {
                let global_v6 = android_snap
                    .map(|s| s.link_addresses.iter().any(|ip| is_global_ipv6(ip)))
                    .unwrap_or(false);
                let mtu = android_snap
                    .and_then(|s| s.mtu)
                    .map(|m| m.min(u16::MAX as u32) as u16)
                    .unwrap_or(1500);
                let dns_v4 = android_snap.and_then(|s| {
                    s.dns_servers
                        .iter()
                        .find_map(|d| d.parse::<Ipv4Addr>().ok())
                });
                (None, global_v6, mtu, dns_v4)
            }
        };

        let win_printer = platform.collect_printer_diagnostics(&recent_events).ok();
        let win_sys = platform.collect_system_hw_diagnostics(&recent_events).ok();

        Self {
            platform,
            android_snap,
            adapters,
            win_net,
            win_printer,
            win_sys,
            has_global_ipv6,
            active_mtu,
            system_dns_v4,
            dual_stack_cell: OnceLock::new(),
            ncsi_cell: OnceLock::new(),
            pmtud_cell: OnceLock::new(),
            dns_cell: OnceLock::new(),
            ntp_cell: OnceLock::new(),
        }
    }

    fn dual_stack(&self) -> &DualStackResult {
        self.dual_stack_cell.get_or_init(|| {
            run_dual_stack_tcp_probe(self.has_global_ipv6, Duration::from_millis(1200))
        })
    }

    fn ncsi(&self) -> &CaptivePortalResult {
        let raw_tcp_ok = self.dual_stack().ipv4_ok;
        self.ncsi_cell
            .get_or_init(|| run_live_ncsi_probe(Duration::from_millis(1500), raw_tcp_ok))
    }

    fn pmtud(&self) -> &PmtudResult {
        self.pmtud_cell.get_or_init(|| {
            let target = Ipv4Addr::new(1, 1, 1, 1);
            binary_search_path_mtu(self.active_mtu, |payload| {
                self.platform
                    .send_icmp_df_probe(target, payload, Duration::from_millis(600))
                    .unwrap_or(false)
            })
        })
    }

    fn dns_comparison(&self) -> &DnsComparisonResult {
        self.dns_cell.get_or_init(|| {
            let domain = "cloudflare.com";
            let timeout = Duration::from_millis(1200);
            let public_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
            let pub_a = query_dns_udp(public_addr, domain, DNS_TYPE_A, timeout);
            let pub_https = query_dns_udp(public_addr, domain, DNS_TYPE_HTTPS, timeout);

            let (sys_label, sys_a, canary_nxdomain) = if let Some(sys_ip) = self.system_dns_v4 {
                let sys_addr = SocketAddr::new(IpAddr::V4(sys_ip), 53);
                let a = query_dns_udp(sys_addr, domain, DNS_TYPE_A, timeout);
                let canary =
                    query_dns_udp(sys_addr, "use-application-dns.net", DNS_TYPE_A, timeout)
                        .map(|r| r.rcode == 3)
                        .unwrap_or(false);
                (sys_ip.to_string(), a, canary)
            } else {
                ("none".to_string(), None, false)
            };

            let pub_merged = pub_a.map(|mut r| {
                if let Some(h) = pub_https {
                    r.has_https_record = r.has_https_record || h.has_https_record;
                }
                r
            });

            evaluate_dns_comparison(
                domain,
                &sys_label,
                sys_a.as_ref(),
                pub_merged.as_ref(),
                canary_nxdomain,
            )
        })
    }

    fn ntp(&self) -> &ClockSkewResult {
        self.ntp_cell
            .get_or_init(|| run_live_sntp_probe("time.cloudflare.com", Duration::from_millis(1200)))
    }

    fn detected_portal_url(&self) -> Option<String> {
        self.ncsi_cell.get().and_then(|n| n.portal_url.clone())
    }
}

fn make_probe_result(
    entry: &CatalogEntry,
    status: DiagnosisStatus,
    severity: FindingSeverity,
    indeterminate_reason: Option<String>,
    evidence: Vec<EvidenceItem>,
    repair: Option<RepairDescriptor>,
    start: Instant,
) -> ProbeResult {
    ProbeResult {
        probe_id: entry.id.clone(),
        phase: entry.phase,
        domain: entry.domain,
        frequency: entry.frequency,
        status,
        severity,
        title_key: entry.title_key.clone(),
        cause_key: entry.cause_key.clone(),
        remediation_key: entry.remediation_key.clone(),
        indeterminate_reason,
        evidence,
        repair,
        duration_ms: start.elapsed().as_millis() as u64,
    }
}

impl<'a> ProbeExecutor for LiveCascadeExecutor<'a> {
    fn execute(&self, entry: &CatalogEntry, env: &EnvironmentContext) -> ProbeResult {
        let start = Instant::now();
        match entry.id.as_str() {
            "phase0.env.context" => make_probe_result(
                entry,
                DiagnosisStatus::Rejected,
                FindingSeverity::Info,
                None,
                vec![
                    EvidenceItem {
                        key: "os".into(),
                        label: "OS".into(),
                        value: format!("{} {}", env.os_name, env.os_version),
                        numeric_metric: None,
                    },
                    EvidenceItem {
                        key: "privilege".into(),
                        label: "Privilege level".into(),
                        value: format!("{:?}", env.privilege_level),
                        numeric_metric: None,
                    },
                    EvidenceItem {
                        key: "storage_mode".into(),
                        label: "Storage mode".into(),
                        value: format!("{:?}", env.storage_mode),
                        numeric_metric: None,
                    },
                ],
                None,
                start,
            ),

            "phase0.win.pending_reboot" => match self.platform.read_pending_reboot() {
                Ok(details) if details.supported => {
                    let triggered = details.sources_triggered.len();
                    let status = if details.pending {
                        DiagnosisStatus::Confirmed
                    } else {
                        DiagnosisStatus::Rejected
                    };
                    make_probe_result(
                        entry,
                        status,
                        if details.pending {
                            FindingSeverity::Warning
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        vec![
                            EvidenceItem {
                                key: "pending_reboot_sources_triggered".into(),
                                label: "Triggered reboot sources".into(),
                                value: if details.sources_triggered.is_empty() {
                                    "None (0 of 5)".into()
                                } else {
                                    details.sources_triggered.join(", ")
                                },
                                numeric_metric: Some(triggered as f64),
                            },
                            EvidenceItem {
                                key: "pending_reboot_checked".into(),
                                label: "Sources inspected".into(),
                                value: details.checked_sources.join(" | "),
                                numeric_metric: None,
                            },
                        ],
                        if details.pending {
                            entry.repair.clone()
                        } else {
                            None
                        },
                        start,
                    )
                }
                Ok(_) => make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("Not applicable on this platform.".into()),
                    vec![],
                    None,
                    start,
                ),
                Err(err) => make_probe_result(
                    entry,
                    DiagnosisStatus::Indeterminate,
                    FindingSeverity::Warning,
                    Some(err.to_string()),
                    vec![],
                    None,
                    start,
                ),
            },

            "phase0.android.sandbox" => {
                let mut evidence = vec![EvidenceItem {
                    key: "limits_count".into(),
                    label: "Active sandbox boundaries".into(),
                    value: env.platform_limits.len().to_string(),
                    numeric_metric: Some(env.platform_limits.len() as f64),
                }];
                if let Some(snap) = self.android_snap {
                    evidence.push(EvidenceItem {
                        key: "android_transport".into(),
                        label: "ConnectivityManager transport".into(),
                        value: format!(
                            "{} (validated={}, captivePortal={}, metered={})",
                            snap.active_transport,
                            snap.is_validated,
                            snap.has_captive_portal,
                            snap.is_metered
                        ),
                        numeric_metric: None,
                    });
                    evidence.push(EvidenceItem {
                        key: "android_permissions".into(),
                        label: "Android 16/17 permissions".into(),
                        value: format!(
                            "NEARBY_WIFI_DEVICES={}, ACCESS_LOCAL_NETWORK={}",
                            snap.nearby_wifi_granted, snap.local_network_granted
                        ),
                        numeric_metric: None,
                    });
                    evidence.push(EvidenceItem {
                        key: "android_wifi_scan_budget".into(),
                        label: "Wi-Fi scan throttle budget (4 / 2 min)".into(),
                        value: format!("{}/4 scans remaining", snap.wifi_scan_budget_remaining),
                        numeric_metric: Some(snap.wifi_scan_budget_remaining as f64),
                    });
                    if let Some(ref proxy) = snap.http_proxy {
                        evidence.push(EvidenceItem {
                            key: "android_http_proxy".into(),
                            label: "LinkProperties HTTP proxy".into(),
                            value: proxy.clone(),
                            numeric_metric: None,
                        });
                    }
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Rejected,
                    FindingSeverity::Info,
                    None,
                    evidence,
                    None,
                    start,
                )
            }

            "phase1.link.interface_state" => {
                if let Some(snap) = self.android_snap {
                    let link_down = snap.active_transport == "None";
                    return make_probe_result(
                        entry,
                        if link_down {
                            DiagnosisStatus::Confirmed
                        } else {
                            DiagnosisStatus::Rejected
                        },
                        if link_down {
                            FindingSeverity::Critical
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        vec![EvidenceItem {
                            key: "active_transport".into(),
                            label: "Active transport".into(),
                            value: snap.active_transport.clone(),
                            numeric_metric: None,
                        }],
                        if link_down {
                            entry.repair.clone()
                        } else {
                            None
                        },
                        start,
                    );
                }

                match &self.adapters {
                    Ok(adapters) => {
                        let active_non_loopback: Vec<&NetworkAdapterSummary> = adapters
                            .iter()
                            .filter(|a| a.interface_type != "Loopback" && a.oper_status == "Up")
                            .collect();
                        let link_down = active_non_loopback.is_empty();
                        make_probe_result(
                            entry,
                            if link_down {
                                DiagnosisStatus::Confirmed
                            } else {
                                DiagnosisStatus::Rejected
                            },
                            if link_down {
                                FindingSeverity::Critical
                            } else {
                                FindingSeverity::Info
                            },
                            None,
                            vec![
                                EvidenceItem {
                                    key: "active_adapters".into(),
                                    label: "Active non-loopback interfaces".into(),
                                    value: if active_non_loopback.is_empty() {
                                        "None".into()
                                    } else {
                                        active_non_loopback
                                            .iter()
                                            .map(|a| format!("{} ({})", a.name, a.interface_type))
                                            .collect::<Vec<_>>()
                                            .join(", ")
                                    },
                                    numeric_metric: Some(active_non_loopback.len() as f64),
                                },
                                EvidenceItem {
                                    key: "total_adapters".into(),
                                    label: "Total interfaces enumerated".into(),
                                    value: adapters.len().to_string(),
                                    numeric_metric: None,
                                },
                            ],
                            if link_down {
                                entry.repair.clone()
                            } else {
                                None
                            },
                            start,
                        )
                    }
                    Err(err) => make_probe_result(
                        entry,
                        DiagnosisStatus::Indeterminate,
                        FindingSeverity::Warning,
                        Some(err.clone()),
                        vec![],
                        None,
                        start,
                    ),
                }
            }

            "phase1.wifi.sticky_interference" => {
                if let Some(ref snap) = self.win_net {
                    if let Some(ref wifi) = snap.wifi {
                        let (status, detail) = evaluate_wifi_sticky(wifi);
                        let mut evidence = vec![
                            EvidenceItem {
                                key: "wifi_ssid".into(),
                                label: "Connected SSID".into(),
                                value: wifi.connected_ssid.clone(),
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "wifi_rssi_dbm".into(),
                                label: "Current signal (RSSI)".into(),
                                value: format!(
                                    "{} dBm ({}%)",
                                    wifi.current_rssi_dbm, wifi.signal_quality_pct
                                ),
                                numeric_metric: Some((-wifi.current_rssi_dbm) as f64),
                            },
                            EvidenceItem {
                                key: "wifi_verdict".into(),
                                label: "Evaluation".into(),
                                value: detail,
                                numeric_metric: None,
                            },
                        ];
                        if let Some(n) = wifi.strongest_same_ssid_neighbor_dbm {
                            evidence.push(EvidenceItem {
                                key: "wifi_strongest_neighbor_dbm".into(),
                                label: "Strongest same-SSID neighbor".into(),
                                value: format!("{n} dBm"),
                                numeric_metric: None,
                            });
                        }
                        if let Some(tx) = wifi.tx_rate_mbps {
                            evidence.push(EvidenceItem {
                                key: "wifi_tx_rate_mbps".into(),
                                label: "Current link Tx rate".into(),
                                value: format!("{tx} Mbps"),
                                numeric_metric: None,
                            });
                        }
                        return make_probe_result(
                            entry,
                            status,
                            if status == DiagnosisStatus::Confirmed {
                                FindingSeverity::Warning
                            } else {
                                FindingSeverity::Info
                            },
                            None,
                            evidence,
                            if status == DiagnosisStatus::Confirmed {
                                entry.repair.clone()
                            } else {
                                None
                            },
                            start,
                        );
                    }
                    return make_probe_result(
                        entry,
                        DiagnosisStatus::Passthrough,
                        FindingSeverity::Info,
                        Some(
                            "No active Wi-Fi association detected (wired or disconnected).".into(),
                        ),
                        vec![],
                        None,
                        start,
                    );
                }
                if let Some(snap) = self.android_snap {
                    if snap.active_transport != "Wi-Fi" {
                        return make_probe_result(
                            entry,
                            DiagnosisStatus::Passthrough,
                            FindingSeverity::Info,
                            Some(format!(
                                "Active Android transport is {}, not Wi-Fi.",
                                snap.active_transport
                            )),
                            vec![],
                            None,
                            start,
                        );
                    }
                    if let Some(rssi) = snap.wifi_rssi_dbm {
                        let quality = ((rssi + 100) * 2).clamp(0, 100) as u32;
                        let wifi_in = WifiStickyInput {
                            connected_ssid: snap
                                .wifi_ssid
                                .clone()
                                .unwrap_or_else(|| "Wi-Fi (SSID hidden by OS)".into()),
                            current_rssi_dbm: rssi,
                            signal_quality_pct: quality,
                            strongest_same_ssid_neighbor_dbm: snap.wifi_strongest_neighbor_dbm,
                            tx_rate_mbps: snap.wifi_link_speed_mbps,
                        };
                        let (status, detail) = evaluate_wifi_sticky(&wifi_in);
                        let mut evidence = vec![
                            EvidenceItem {
                                key: "wifi_ssid".into(),
                                label: "Connected SSID".into(),
                                value: wifi_in.connected_ssid,
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "wifi_rssi_dbm".into(),
                                label: "Current signal (RSSI)".into(),
                                value: format!("{rssi} dBm ({quality}%)"),
                                numeric_metric: Some((-rssi) as f64),
                            },
                            EvidenceItem {
                                key: "android_scan_budget".into(),
                                label: "Wi-Fi scan throttle budget".into(),
                                value: format!(
                                    "{}/4 scans remaining (2-min window; cached scanResults used)",
                                    snap.wifi_scan_budget_remaining
                                ),
                                numeric_metric: Some(snap.wifi_scan_budget_remaining as f64),
                            },
                            EvidenceItem {
                                key: "wifi_verdict".into(),
                                label: "Evaluation".into(),
                                value: detail,
                                numeric_metric: None,
                            },
                        ];
                        if let Some(n) = snap.wifi_strongest_neighbor_dbm {
                            evidence.push(EvidenceItem {
                                key: "wifi_strongest_neighbor_dbm".into(),
                                label: "Strongest same-SSID neighbor".into(),
                                value: format!("{n} dBm"),
                                numeric_metric: None,
                            });
                        }
                        return make_probe_result(
                            entry,
                            status,
                            if status == DiagnosisStatus::Confirmed {
                                FindingSeverity::Warning
                            } else {
                                FindingSeverity::Info
                            },
                            None,
                            evidence,
                            if status == DiagnosisStatus::Confirmed {
                                entry.repair.clone()
                            } else {
                                None
                            },
                            start,
                        );
                    }
                    return make_probe_result(
                        entry,
                        DiagnosisStatus::Indeterminate,
                        FindingSeverity::Info,
                        Some(
                            "Android requires NEARBY_WIFI_DEVICES permission to inspect Wi-Fi RSSI and roaming neighbors."
                                .into(),
                        ),
                        vec![EvidenceItem {
                            key: "nearby_wifi_granted".into(),
                            label: "NEARBY_WIFI_DEVICES granted".into(),
                            value: snap.nearby_wifi_granted.to_string(),
                            numeric_metric: None,
                        }],
                        None,
                        start,
                    );
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("No Wi-Fi telemetry available on this platform.".into()),
                    vec![],
                    None,
                    start,
                )
            }

            "phase1.eth.eee_duplex" => {
                if let Some(ref snap) = self.win_net {
                    if let Some(ref eth) = snap.ethernet {
                        let (status, detail) = evaluate_eee_duplex(eth);
                        return make_probe_result(
                            entry,
                            status,
                            if status == DiagnosisStatus::Confirmed {
                                FindingSeverity::Warning
                            } else {
                                FindingSeverity::Info
                            },
                            None,
                            vec![
                                EvidenceItem {
                                    key: "eth_adapter".into(),
                                    label: "Ethernet adapter".into(),
                                    value: eth.adapter_name.clone(),
                                    numeric_metric: None,
                                },
                                EvidenceItem {
                                    key: "eth_eee_enabled".into(),
                                    label: "EEE enabled".into(),
                                    value: eth.eee_enabled.to_string(),
                                    numeric_metric: None,
                                },
                                EvidenceItem {
                                    key: "eth_half_duplex".into(),
                                    label: "Half-Duplex detected".into(),
                                    value: eth.half_duplex_detected.to_string(),
                                    numeric_metric: None,
                                },
                                EvidenceItem {
                                    key: "eth_recent_flaps".into(),
                                    label: "Recent link-disconnect events (27/32)".into(),
                                    value: eth.recent_link_flap_events.to_string(),
                                    numeric_metric: Some(eth.recent_link_flap_events as f64),
                                },
                                EvidenceItem {
                                    key: "eth_verdict".into(),
                                    label: "Evaluation".into(),
                                    value: detail,
                                    numeric_metric: None,
                                },
                            ],
                            if status == DiagnosisStatus::Confirmed {
                                entry.repair.clone()
                            } else {
                                None
                            },
                            start,
                        );
                    }
                    return make_probe_result(
                        entry,
                        DiagnosisStatus::Passthrough,
                        FindingSeverity::Info,
                        Some("No active wired Ethernet adapter detected.".into()),
                        vec![],
                        None,
                        start,
                    );
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("Windows Ethernet NIC inspection not available on this platform.".into()),
                    vec![],
                    None,
                    start,
                )
            }

            "phase1.ipv4.arp_conflict" => {
                if let Some(ref snap) = self.win_net {
                    let arp = &snap.arp_conflict;
                    let status = if arp.conflict_detected {
                        DiagnosisStatus::Confirmed
                    } else {
                        DiagnosisStatus::Rejected
                    };
                    return make_probe_result(
                        entry,
                        status,
                        if arp.conflict_detected {
                            FindingSeverity::Warning
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        vec![
                            EvidenceItem {
                                key: "event_4199_count".into(),
                                label: "Tcpip Event 4199 occurrences".into(),
                                value: arp.event_4199_count.to_string(),
                                numeric_metric: Some(arp.event_4199_count as f64),
                            },
                            EvidenceItem {
                                key: "arp_table_entries".into(),
                                label: "IPv4 ARP neighbor entries".into(),
                                value: arp.arp_table_entries.to_string(),
                                numeric_metric: Some(arp.arp_table_entries as f64),
                            },
                            EvidenceItem {
                                key: "arp_detail".into(),
                                label: "Evaluation".into(),
                                value: arp.detail.clone(),
                                numeric_metric: None,
                            },
                        ],
                        if arp.conflict_detected {
                            entry.repair.clone()
                        } else {
                            None
                        },
                        start,
                    );
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some(
                        "ARP table inspection is Windows-only (restricted on Android 10+).".into(),
                    ),
                    vec![],
                    None,
                    start,
                )
            }

            "phase2.vpn.kill_switch" => {
                if let Some(ref snap) = self.win_net {
                    let mut vpn_in = snap.vpn_routes.clone();
                    vpn_in.external_tcp_443_ok = self.dual_stack().ipv4_ok;
                    let (status, detail) = evaluate_vpn_kill_switch(&vpn_in);
                    let live_repair = if status == DiagnosisStatus::Confirmed {
                        Some(RepairDescriptor {
                            action_id: "repair.demo.navigated_network".into(),
                            risk: RepairRisk::NoRollback,
                            title_key: "repair.link.nav.title".into(),
                            description_key: "repair.link.nav.desc".into(),
                            affects_managed_policy: false,
                            requires_uac: false,
                            before_preview: detail.clone(),
                            after_preview: "Reconnect and cleanly disconnect VPN client or open Network settings".into(),
                            android_panel: Some("internet".into()),
                            navigation_steps: vec![
                                "Open your VPN client and cleanly connect then disconnect (or disable its Kill Switch toggle).".into(),
                                "If the VPN app is uninstalled, remove its residual virtual adapter in Network Connections.".into(),
                            ],
                        })
                    } else {
                        None
                    };
                    return make_probe_result(
                        entry,
                        status,
                        if status == DiagnosisStatus::Confirmed {
                            FindingSeverity::Critical
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        vec![
                            EvidenceItem {
                                key: "active_vpn_up".into(),
                                label: "Active VPN tunnel Up".into(),
                                value: vpn_in.active_vpn_up.to_string(),
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "split_default_routes".into(),
                                label: "Split-default routes (0.0.0.0/1 + 128.0.0.0/1)".into(),
                                value: vpn_in.split_default_routes_present.to_string(),
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "residual_vpn_routes".into(),
                                label: "Stale routes on down tunnels".into(),
                                value: if vpn_in.residual_vpn_routes_on_down_iface.is_empty() {
                                    "0".into()
                                } else {
                                    vpn_in.residual_vpn_routes_on_down_iface.join("; ")
                                },
                                numeric_metric: Some(
                                    vpn_in.residual_vpn_routes_on_down_iface.len() as f64,
                                ),
                            },
                            EvidenceItem {
                                key: "vpn_verdict".into(),
                                label: "Evaluation".into(),
                                value: detail,
                                numeric_metric: None,
                            },
                        ],
                        live_repair,
                        start,
                    );
                }
                if let Some(snap) = self.android_snap {
                    let tcp_ok = self.dual_stack().ipv4_ok;
                    let (status, detail) = evaluate_android_vpn(&AndroidVpnInput {
                        is_vpn_active: snap.is_vpn_active,
                        is_validated: snap.is_validated,
                        has_captive_portal: snap.has_captive_portal,
                        tcp_443_ok: tcp_ok,
                    });
                    let repair = if status == DiagnosisStatus::Confirmed {
                        Some(RepairDescriptor {
                            action_id: "repair.demo.navigated_network".into(),
                            risk: RepairRisk::NoRollback,
                            title_key: "repair.link.nav.title".into(),
                            description_key: "repair.link.nav.desc".into(),
                            affects_managed_policy: false,
                            requires_uac: false,
                            before_preview: detail.clone(),
                            after_preview: "Open Android VPN Settings to reconnect or pause Always-on VPN".into(),
                            android_panel: Some("vpn".into()),
                            navigation_steps: vec![
                                "Open Android VPN settings via the button below.".into(),
                                "Disconnect and reconnect the active VPN profile, or check Always-on VPN block.".into(),
                            ],
                        })
                    } else {
                        None
                    };
                    return make_probe_result(
                        entry,
                        status,
                        if status == DiagnosisStatus::Confirmed {
                            FindingSeverity::Critical
                        } else {
                            FindingSeverity::Info
                        },
                        if status == DiagnosisStatus::Indeterminate {
                            Some(detail.clone())
                        } else {
                            None
                        },
                        vec![
                            EvidenceItem {
                                key: "android_vpn_active".into(),
                                label: "Android TRANSPORT_VPN active".into(),
                                value: snap.is_vpn_active.to_string(),
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "android_tcp_443_ok".into(),
                                label: "Direct TCP 1.1.1.1:443 (non-ICMP)".into(),
                                value: tcp_ok.to_string(),
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "vpn_verdict".into(),
                                label: "Evaluation".into(),
                                value: detail,
                                numeric_metric: None,
                            },
                        ],
                        repair,
                        start,
                    );
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("VPN kill-switch probe requires Windows routing table or Android ConnectivityManager.".into()),
                    vec![],
                    None,
                    start,
                )
            }

            "phase2.proxy.desync" => {
                if let Some(ref snap) = self.win_net {
                    let v = evaluate_proxy_desync(&snap.proxy);
                    return make_probe_result(
                        entry,
                        v.status,
                        if v.status == DiagnosisStatus::Confirmed {
                            FindingSeverity::Warning
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        vec![
                            EvidenceItem {
                                key: "wininet_proxy".into(),
                                label: "WinINET (browser) proxy".into(),
                                value: if snap.proxy.wininet_proxy_enabled {
                                    snap.proxy
                                        .wininet_proxy_server
                                        .clone()
                                        .unwrap_or_else(|| "Enabled (empty)".into())
                                } else {
                                    "Direct (disabled)".into()
                                },
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "wininet_pac".into(),
                                label: "WinINET AutoConfigURL (PAC)".into(),
                                value: snap
                                    .proxy
                                    .wininet_pac_url
                                    .clone()
                                    .unwrap_or_else(|| "None".into()),
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "winhttp_proxy".into(),
                                label: "WinHTTP (system services) proxy".into(),
                                value: snap
                                    .proxy
                                    .winhttp_proxy_server
                                    .clone()
                                    .unwrap_or_else(|| "DIRECT".into()),
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "corporate_pac_protected".into(),
                                label: "Corporate / PAC safeguard".into(),
                                value: if v.corporate_pac_protected {
                                    "Active (blind PAC wipe blocked)".into()
                                } else {
                                    "Personal device".into()
                                },
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "proxy_verdict".into(),
                                label: "Evaluation".into(),
                                value: v.detail,
                                numeric_metric: None,
                            },
                        ],
                        if v.status == DiagnosisStatus::Confirmed {
                            entry.repair.clone()
                        } else {
                            None
                        },
                        start,
                    );
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("WinINET/WinHTTP proxy probe applies to Windows.".into()),
                    vec![],
                    None,
                    start,
                )
            }

            "phase3.captive_portal.ncsi" => {
                let ncsi = self.ncsi();
                if let Some(snap) = self.android_snap {
                    let (status, detail) = evaluate_android_captive(&AndroidCaptiveInput {
                        capability_captive_portal: snap.has_captive_portal,
                        is_validated: snap.is_validated,
                        ncsi_confirmed_portal: ncsi.verdict
                            == sondakit_probes::captive::CaptivePortalVerdict::CaptivePortalDetected,
                        tcp_443_ok: ncsi.raw_internet_tcp_ok,
                    });
                    return make_probe_result(
                        entry,
                        status,
                        if status == DiagnosisStatus::Confirmed {
                            FindingSeverity::Warning
                        } else {
                            FindingSeverity::Info
                        },
                        if status == DiagnosisStatus::Indeterminate {
                            Some(detail.clone())
                        } else {
                            None
                        },
                        vec![
                            EvidenceItem {
                                key: "android_cap_captive".into(),
                                label: "NET_CAPABILITY_CAPTIVE_PORTAL".into(),
                                value: snap.has_captive_portal.to_string(),
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "android_cap_validated".into(),
                                label: "NET_CAPABILITY_VALIDATED".into(),
                                value: snap.is_validated.to_string(),
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "raw_internet_tcp_ok".into(),
                                label: "Direct TCP 1.1.1.1:443".into(),
                                value: ncsi.raw_internet_tcp_ok.to_string(),
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "ncsi_detail".into(),
                                label: "Evaluation".into(),
                                value: detail,
                                numeric_metric: None,
                            },
                        ],
                        if status == DiagnosisStatus::Confirmed {
                            entry.repair.clone()
                        } else {
                            None
                        },
                        start,
                    );
                }
                let mut evidence = vec![
                    EvidenceItem {
                        key: "ncsi_verdict".into(),
                        label: "NCSI classification".into(),
                        value: format!("{:?}", ncsi.verdict),
                        numeric_metric: None,
                    },
                    EvidenceItem {
                        key: "ncsi_http_status".into(),
                        label: "HTTP status".into(),
                        value: ncsi
                            .http_status
                            .map(|c| c.to_string())
                            .unwrap_or_else(|| "No response".into()),
                        numeric_metric: None,
                    },
                    EvidenceItem {
                        key: "raw_internet_tcp_ok".into(),
                        label: "Direct TCP 1.1.1.1:443".into(),
                        value: ncsi.raw_internet_tcp_ok.to_string(),
                        numeric_metric: None,
                    },
                    EvidenceItem {
                        key: "ncsi_detail".into(),
                        label: "Evaluation".into(),
                        value: ncsi.detail.clone(),
                        numeric_metric: None,
                    },
                ];
                if let Some(ref url) = ncsi.portal_url {
                    evidence.push(EvidenceItem {
                        key: "captive_portal_url".into(),
                        label: "Detected sign-in URL".into(),
                        value: url.clone(),
                        numeric_metric: None,
                    });
                }
                make_probe_result(
                    entry,
                    ncsi.status,
                    if ncsi.status == DiagnosisStatus::Confirmed {
                        FindingSeverity::Warning
                    } else {
                        FindingSeverity::Info
                    },
                    if ncsi.status == DiagnosisStatus::Indeterminate {
                        Some(ncsi.detail.clone())
                    } else {
                        None
                    },
                    evidence,
                    if ncsi.status == DiagnosisStatus::Confirmed && ncsi.portal_url.is_some() {
                        entry.repair.clone()
                    } else {
                        None
                    },
                    start,
                )
            }

            "phase3.ipv6.happy_eyeballs" => {
                let ds = self.dual_stack();
                let status = evaluate_ipv6_masking(
                    ds.has_global_ipv6,
                    ds.ipv4_ok,
                    ds.ipv4_latency_ms,
                    ds.ipv6_ok,
                    ds.ipv6_latency_ms,
                );
                let evidence = vec![
                    EvidenceItem {
                        key: "has_global_ipv6".into(),
                        label: "Global IPv6 address assigned".into(),
                        value: ds.has_global_ipv6.to_string(),
                        numeric_metric: None,
                    },
                    EvidenceItem {
                        key: "ipv4_tcp_443_ms".into(),
                        label: "AF_INET TCP 1.1.1.1:443".into(),
                        value: match ds.ipv4_latency_ms {
                            Some(ms) => format!("OK ({ms} ms)"),
                            None => format!(
                                "Failed ({})",
                                ds.ipv4_error.as_deref().unwrap_or("timeout")
                            ),
                        },
                        numeric_metric: ds.ipv4_latency_ms.map(|m| m as f64),
                    },
                    EvidenceItem {
                        key: "ipv6_tcp_443_ms".into(),
                        label: "AF_INET6 TCP [2606:4700:4700::1111]:443".into(),
                        value: match ds.ipv6_latency_ms {
                            Some(ms) => format!("OK ({ms} ms)"),
                            None => ds.ipv6_error.clone().unwrap_or_else(|| "Not tested".into()),
                        },
                        numeric_metric: ds.ipv6_latency_ms.map(|m| m as f64),
                    },
                    EvidenceItem {
                        key: "happy_eyeballs_masking".into(),
                        label: "Happy Eyeballs masking suspected".into(),
                        value: ds.happy_eyeballs_masking_suspected.to_string(),
                        numeric_metric: None,
                    },
                ];
                make_probe_result(
                    entry,
                    status,
                    if status == DiagnosisStatus::Confirmed {
                        FindingSeverity::Warning
                    } else {
                        FindingSeverity::Info
                    },
                    if status == DiagnosisStatus::Indeterminate {
                        Some("Both AF_INET and AF_INET6 TCP 443 probes failed.".into())
                    } else {
                        None
                    },
                    evidence,
                    if status == DiagnosisStatus::Confirmed {
                        entry.repair.clone()
                    } else {
                        None
                    },
                    start,
                )
            }

            "phase3.mtu.pmtud_blackhole" => {
                if env.platform != sondakit_core::PlatformKind::Windows {
                    return make_probe_result(
                        entry,
                        DiagnosisStatus::Passthrough,
                        FindingSeverity::Info,
                        Some("Raw ICMP Don't-Fragment MTU probe is Windows-only.".into()),
                        vec![],
                        None,
                        start,
                    );
                }
                let pmtud = self.pmtud();
                let steps_str = pmtud
                    .steps_tested
                    .iter()
                    .map(|(sz, ok)| format!("{sz}:{}", if *ok { "ok" } else { "drop" }))
                    .collect::<Vec<_>>()
                    .join(" -> ");
                let evidence = vec![
                    EvidenceItem {
                        key: "interface_mtu".into(),
                        label: "Interface MTU".into(),
                        value: format!("{} bytes", pmtud.interface_mtu),
                        numeric_metric: Some(pmtud.interface_mtu as f64),
                    },
                    EvidenceItem {
                        key: "discovered_path_mtu".into(),
                        label: "Discovered Path MTU (DF)".into(),
                        value: pmtud
                            .discovered_path_mtu
                            .map(|m| format!("{m} bytes"))
                            .unwrap_or_else(|| "Indeterminate (ICMP blocked)".into()),
                        numeric_metric: pmtud.discovered_path_mtu.map(|m| m as f64),
                    },
                    EvidenceItem {
                        key: "pmtud_steps".into(),
                        label: "Binary search trace".into(),
                        value: steps_str,
                        numeric_metric: Some(pmtud.steps_tested.len() as f64),
                    },
                    EvidenceItem {
                        key: "pmtud_detail".into(),
                        label: "Evaluation".into(),
                        value: pmtud.detail.clone(),
                        numeric_metric: None,
                    },
                ];
                make_probe_result(
                    entry,
                    pmtud.status,
                    if pmtud.status == DiagnosisStatus::Confirmed {
                        FindingSeverity::Warning
                    } else {
                        FindingSeverity::Info
                    },
                    if pmtud.status == DiagnosisStatus::Indeterminate {
                        Some(pmtud.detail.clone())
                    } else {
                        None
                    },
                    evidence,
                    if pmtud.status == DiagnosisStatus::Confirmed {
                        entry.repair.clone()
                    } else {
                        None
                    },
                    start,
                )
            }

            "phase3.sockets.tw_cw" => {
                if let Some(ref snap) = self.win_net {
                    let v = evaluate_tcp_sockets(&snap.tcp_sockets, snap.ephemeral_port_range);
                    let mut evidence = vec![
                        EvidenceItem {
                            key: "total_time_wait".into(),
                            label: "Total TIME_WAIT sockets".into(),
                            value: v.total_time_wait.to_string(),
                            numeric_metric: Some(v.total_time_wait as f64),
                        },
                        EvidenceItem {
                            key: "max_single_target_time_wait".into(),
                            label: "Max TIME_WAIT to single endpoint".into(),
                            value: format!(
                                "{} / {} ephemeral ({})",
                                v.max_single_target_time_wait,
                                snap.ephemeral_port_range,
                                v.hottest_time_wait_target.as_deref().unwrap_or("none")
                            ),
                            numeric_metric: Some(v.max_single_target_time_wait as f64),
                        },
                        EvidenceItem {
                            key: "total_close_wait".into(),
                            label: "Total CLOSE_WAIT sockets".into(),
                            value: v.total_close_wait.to_string(),
                            numeric_metric: Some(v.total_close_wait as f64),
                        },
                        EvidenceItem {
                            key: "sockets_verdict".into(),
                            label: "Evaluation".into(),
                            value: v.detail,
                            numeric_metric: None,
                        },
                    ];
                    if let Some((pid, name, count)) = v.top_close_wait_process {
                        evidence.push(EvidenceItem {
                            key: "top_close_wait_process".into(),
                            label: "Top CLOSE_WAIT owning process".into(),
                            value: format!("{name} (PID {pid}) — {count} sockets"),
                            numeric_metric: Some(count as f64),
                        });
                    }
                    return make_probe_result(
                        entry,
                        v.status,
                        if v.status == DiagnosisStatus::Confirmed {
                            FindingSeverity::Warning
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        evidence,
                        None,
                        start,
                    );
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("Per-PID TCP socket table requires Windows GetExtendedTcpTable.".into()),
                    vec![],
                    None,
                    start,
                )
            }

            "phase3.connectivity.dns_cache" => {
                let dns = self.dns_comparison();
                let stale_suspected =
                    dns.system_answers.is_empty() && !dns.public_answers.is_empty();
                let status = if stale_suspected {
                    DiagnosisStatus::Confirmed
                } else {
                    DiagnosisStatus::Rejected
                };
                let repair = if stale_suspected {
                    Some(RepairDescriptor {
                        action_id: "repair.norisk.flush_dns".into(),
                        risk: RepairRisk::NoRisk,
                        title_key: "repair.dns.flush.title".into(),
                        description_key: "repair.dns.flush.desc".into(),
                        affects_managed_policy: false,
                        requires_uac: false,
                        before_preview: "Local resolver failed while 1.1.1.1 succeeded".into(),
                        after_preview: "Flush Windows DNS cache via dnsapi.dll (RR_NORISK)".into(),
                        android_panel: Some("dns".into()),
                        navigation_steps: vec![],
                    })
                } else {
                    None
                };
                make_probe_result(
                    entry,
                    status,
                    if stale_suspected {
                        FindingSeverity::Warning
                    } else {
                        FindingSeverity::Info
                    },
                    None,
                    vec![
                        EvidenceItem {
                            key: "resolver_server".into(),
                            label: "Primary system DNS".into(),
                            value: dns.system_dns_server.clone(),
                            numeric_metric: None,
                        },
                        EvidenceItem {
                            key: "resolver_answers".into(),
                            label: "System DNS answers".into(),
                            value: if dns.system_answers.is_empty() {
                                "None".into()
                            } else {
                                dns.system_answers.join(", ")
                            },
                            numeric_metric: None,
                        },
                    ],
                    repair,
                    start,
                )
            }

            "phase4.dns.split_resolution" => {
                let dns = self.dns_comparison();
                if let Some(snap) = self.android_snap {
                    let (status, detail) = evaluate_android_private_dns(&AndroidPrivateDnsInput {
                        private_dns_active: snap.private_dns_active,
                        private_dns_server: snap.private_dns_server.clone(),
                        dns_servers: snap.dns_servers.clone(),
                        tcp_443_ok: self.dual_stack().ipv4_ok,
                        system_dns_ok: !dns.system_answers.is_empty(),
                    });
                    let repair = if status == DiagnosisStatus::Confirmed {
                        Some(RepairDescriptor {
                            action_id: "repair.demo.navigated_network".into(),
                            risk: RepairRisk::NoRollback,
                            title_key: "repair.link.nav.title".into(),
                            description_key: "repair.link.nav.desc".into(),
                            affects_managed_policy: false,
                            requires_uac: false,
                            before_preview: detail.clone(),
                            after_preview: "Open Android Private DNS settings to verify or set Automatic".into(),
                            android_panel: Some("dns".into()),
                            navigation_steps: vec![
                                "Open Network & internet -> Private DNS.".into(),
                                "Verify the custom DoT hostname spelling or switch temporarily to Automatic.".into(),
                            ],
                        })
                    } else {
                        None
                    };
                    return make_probe_result(
                        entry,
                        status,
                        if status == DiagnosisStatus::Confirmed {
                            FindingSeverity::Warning
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        vec![
                            EvidenceItem {
                                key: "android_private_dns".into(),
                                label: "Android Private DNS (DoT)".into(),
                                value: format!(
                                    "active={}, server={}",
                                    snap.private_dns_active,
                                    snap.private_dns_server
                                        .as_deref()
                                        .unwrap_or("automatic/off")
                                ),
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "android_dns_servers".into(),
                                label: "LinkProperties DNS servers".into(),
                                value: if snap.dns_servers.is_empty() {
                                    "None".into()
                                } else {
                                    snap.dns_servers.join(", ")
                                },
                                numeric_metric: Some(snap.dns_servers.len() as f64),
                            },
                            EvidenceItem {
                                key: "dns_verdict".into(),
                                label: "Evaluation".into(),
                                value: detail,
                                numeric_metric: None,
                            },
                        ],
                        repair,
                        start,
                    );
                }
                let evidence = vec![
                    EvidenceItem {
                        key: "dns_domain_tested".into(),
                        label: "Domain tested".into(),
                        value: dns.domain_tested.clone(),
                        numeric_metric: None,
                    },
                    EvidenceItem {
                        key: "dns_system_server".into(),
                        label: "System DNS server".into(),
                        value: format!(
                            "{} -> [{}]",
                            dns.system_dns_server,
                            dns.system_answers.join(", ")
                        ),
                        numeric_metric: None,
                    },
                    EvidenceItem {
                        key: "dns_public_server".into(),
                        label: "Public reference (1.1.1.1)".into(),
                        value: format!("[{}]", dns.public_answers.join(", ")),
                        numeric_metric: None,
                    },
                    EvidenceItem {
                        key: "dns_https_type65".into(),
                        label: "RFC 9460 HTTPS (Type 65) record".into(),
                        value: if dns.https_record_present {
                            "Present".into()
                        } else {
                            "Not present".into()
                        },
                        numeric_metric: None,
                    },
                    EvidenceItem {
                        key: "dns_doh_canary".into(),
                        label: "Firefox DoH canary (use-application-dns.net)".into(),
                        value: if dns.firefox_doh_canary_blocked {
                            "NXDOMAIN (network disables browser DoH)".into()
                        } else {
                            "Not blocked".into()
                        },
                        numeric_metric: None,
                    },
                    EvidenceItem {
                        key: "dns_verdict".into(),
                        label: "Evaluation".into(),
                        value: dns.detail.clone(),
                        numeric_metric: None,
                    },
                ];
                make_probe_result(
                    entry,
                    dns.status,
                    if dns.status == DiagnosisStatus::Confirmed {
                        FindingSeverity::Warning
                    } else {
                        FindingSeverity::Info
                    },
                    if dns.status == DiagnosisStatus::Indeterminate {
                        Some(dns.detail.clone())
                    } else {
                        None
                    },
                    evidence,
                    if dns.status == DiagnosisStatus::Confirmed {
                        entry.repair.clone()
                    } else {
                        None
                    },
                    start,
                )
            }

            "phase4.time.clock_skew" => {
                let ntp = self.ntp();
                let mut evidence = vec![
                    EvidenceItem {
                        key: "ntp_server".into(),
                        label: "SNTP reference server".into(),
                        value: format!(
                            "{} (stratum {})",
                            ntp.server_used,
                            ntp.stratum
                                .map(|s| s.to_string())
                                .unwrap_or_else(|| "n/a".into())
                        ),
                        numeric_metric: None,
                    },
                    EvidenceItem {
                        key: "clock_offset_abs_seconds".into(),
                        label: "Clock offset".into(),
                        value: ntp
                            .offset_seconds
                            .map(|o| format!("{o:+.2} s"))
                            .unwrap_or_else(|| "Unreachable (UDP 123 blocked)".into()),
                        numeric_metric: ntp.offset_seconds.map(|o| o.abs()),
                    },
                    EvidenceItem {
                        key: "ntp_detail".into(),
                        label: "Evaluation".into(),
                        value: ntp.detail.clone(),
                        numeric_metric: None,
                    },
                ];
                if let Some(ref snap) = self.win_net {
                    evidence.push(EvidenceItem {
                        key: "w32time_config".into(),
                        label: "Windows Time (W32Time)".into(),
                        value: format!(
                            "Type={} | Server={}",
                            snap.dns_trust.w32time_type, snap.dns_trust.w32time_server
                        ),
                        numeric_metric: None,
                    });
                }
                let sev = match ntp.severity {
                    ClockSkewSeverity::KerberosAndTlsBroken => FindingSeverity::Critical,
                    ClockSkewSeverity::TotpAtRisk | ClockSkewSeverity::NtpBlockedOrUnreachable => {
                        FindingSeverity::Warning
                    }
                    ClockSkewSeverity::Ok => FindingSeverity::Info,
                };
                make_probe_result(
                    entry,
                    ntp.status,
                    sev,
                    if ntp.status == DiagnosisStatus::Indeterminate {
                        Some(ntp.detail.clone())
                    } else {
                        None
                    },
                    evidence,
                    if ntp.status == DiagnosisStatus::Confirmed {
                        entry.repair.clone()
                    } else {
                        None
                    },
                    start,
                )
            }

            "phase4.trust.rootca_llmnr" => {
                if let Some(ref snap) = self.win_net {
                    let trust = &snap.dns_trust;
                    let root_store_broken = trust.root_ca_count < 10;
                    let status = if root_store_broken {
                        DiagnosisStatus::Confirmed
                    } else {
                        DiagnosisStatus::Rejected
                    };
                    let mut evidence = vec![
                        EvidenceItem {
                            key: "root_ca_count".into(),
                            label: "Windows ROOT CA certificates".into(),
                            value: trust.root_ca_count.to_string(),
                            numeric_metric: Some(trust.root_ca_count as f64),
                        },
                        EvidenceItem {
                            key: "llmnr_enabled".into(),
                            label: "LLMNR multicast fallback".into(),
                            value: if trust.llmnr_enabled {
                                "Enabled (Windows default)".into()
                            } else {
                                "Disabled via policy".into()
                            },
                            numeric_metric: None,
                        },
                    ];
                    if trust.llmnr_enabled
                        && matches!(
                            env.management_mode,
                            ManagementMode::DomainJoined | ManagementMode::MdmManaged
                        )
                    {
                        evidence.push(EvidenceItem {
                            key: "llmnr_managed_note".into(),
                            label: "Enterprise hardening note".into(),
                            value: "LLMNR is enabled on a managed device; IT may disable it via GPO once unicast DNS covers all hosts.".into(),
                            numeric_metric: None,
                        });
                    }
                    return make_probe_result(
                        entry,
                        status,
                        if root_store_broken {
                            FindingSeverity::Critical
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        evidence,
                        None,
                        start,
                    );
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("Windows Root CA & LLMNR registry check applies to Windows.".into()),
                    vec![],
                    None,
                    start,
                )
            }

            "phase5.printer.spooler_path" => {
                if let Some(ref audit) = self.win_printer {
                    let (status, detail) = evaluate_windows_printer_path(audit);
                    let wsd_count = audit.queues.iter().filter(|q| q.is_wsd_port).count();
                    let snmp_bad = audit
                        .queues
                        .iter()
                        .filter(|q| {
                            q.is_tcp_ip_port
                                && q.snmp_status_enabled
                                && q.snmp_port_reachable == Some(false)
                        })
                        .count();
                    return make_probe_result(
                        entry,
                        status,
                        if status == DiagnosisStatus::Confirmed {
                            FindingSeverity::Warning
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        vec![
                            EvidenceItem {
                                key: "printer_queue_count".into(),
                                label: "Physical/network printer queues".into(),
                                value: audit.queues.len().to_string(),
                                numeric_metric: Some(audit.queues.len() as f64),
                            },
                            EvidenceItem {
                                key: "printer_wsd_count".into(),
                                label: "Queues using WSD port".into(),
                                value: wsd_count.to_string(),
                                numeric_metric: Some(wsd_count as f64),
                            },
                            EvidenceItem {
                                key: "printer_snmp_offline_count".into(),
                                label: "TCP/IP queues with unreachable SNMP polling".into(),
                                value: snmp_bad.to_string(),
                                numeric_metric: Some(snmp_bad as f64),
                            },
                            EvidenceItem {
                                key: "spooler_status".into(),
                                label: "Print Spooler / winprint.dll".into(),
                                value: format!(
                                    "spoolerEnabled={}, winprintDll={}, recentCrashes(7031/7034)={}",
                                    audit.spooler_running,
                                    audit.winprint_dll_present,
                                    audit.spooler_crash_events_7031_7034
                                ),
                                numeric_metric: Some(audit.spooler_crash_events_7031_7034 as f64),
                            },
                            EvidenceItem {
                                key: "printer_verdict".into(),
                                label: "Evaluation".into(),
                                value: detail,
                                numeric_metric: None,
                            },
                        ],
                        if status == DiagnosisStatus::Confirmed {
                            entry.repair.clone()
                        } else {
                            None
                        },
                        start,
                    );
                }
                if self.android_snap.is_some() {
                    return make_probe_result(
                        entry,
                        DiagnosisStatus::Rejected,
                        FindingSeverity::Info,
                        None,
                        vec![EvidenceItem {
                            key: "android_print_note".into(),
                            label: "Android Mopria / IPP Everywhere".into(),
                            value: "Use Tools -> Printer on IP or Android Print Settings (mDNS _ipp._tcp discovery supported)."
                                .into(),
                            numeric_metric: None,
                        }],
                        None,
                        start,
                    );
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("Windows Print Spooler inspection not available on this platform.".into()),
                    vec![],
                    None,
                    start,
                )
            }

            "phase5.printer.printnightmare_ipp" => {
                if let Some(ref audit) = self.win_printer {
                    let (status, detail) = evaluate_printnightmare(audit);
                    return make_probe_result(
                        entry,
                        status,
                        if status == DiagnosisStatus::Confirmed {
                            FindingSeverity::Warning
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        vec![
                            EvidenceItem {
                                key: "printnightmare_errors".into(),
                                label: "Detected RPC errors".into(),
                                value: if audit.printnightmare_rpc_errors_detected.is_empty() {
                                    "None".into()
                                } else {
                                    audit.printnightmare_rpc_errors_detected.join(", ")
                                },
                                numeric_metric: Some(
                                    audit.printnightmare_rpc_errors_detected.len() as f64,
                                ),
                            },
                            EvidenceItem {
                                key: "printnightmare_policies".into(),
                                label: "Point-and-Print security posture".into(),
                                value: format!(
                                    "RpcAuthnLevelPrivacyEnabled={:?}, RestrictDriverInstallToAdmins={:?}",
                                    audit.rpc_authn_level_privacy_enabled,
                                    audit.restrict_driver_install_to_admins
                                ),
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "printnightmare_verdict".into(),
                                label: "Evaluation".into(),
                                value: detail,
                                numeric_metric: None,
                            },
                        ],
                        if status == DiagnosisStatus::Confirmed {
                            entry.repair.clone()
                        } else {
                            None
                        },
                        start,
                    );
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("PrintNightmare check applies to Windows.".into()),
                    vec![],
                    None,
                    start,
                )
            }

            "phase5.printer.usb_suspend" => {
                if let Some(ref audit) = self.win_printer {
                    let (status, detail) = evaluate_usb_printer_suspend(audit);
                    return make_probe_result(
                        entry,
                        status,
                        if status == DiagnosisStatus::Confirmed {
                            FindingSeverity::Warning
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        vec![
                            EvidenceItem {
                                key: "has_usb_printer".into(),
                                label: "USB printer queue detected".into(),
                                value: audit.has_usb_printer.to_string(),
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "usb_selective_suspend".into(),
                                label: "USB Selective Suspend enabled".into(),
                                value: audit.usb_selective_suspend_enabled.to_string(),
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "usb_suspend_verdict".into(),
                                label: "Evaluation".into(),
                                value: detail,
                                numeric_metric: None,
                            },
                        ],
                        if status == DiagnosisStatus::Confirmed {
                            entry.repair.clone()
                        } else {
                            None
                        },
                        start,
                    );
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("USB Selective Suspend check applies to Windows.".into()),
                    vec![],
                    None,
                    start,
                )
            }

            "phase5.storage.smart_trend" => {
                if let Some(ref sys) = self.win_sys {
                    if let Some(drive) = sys.smart_drives.first() {
                        let (status, verdict, detail) = evaluate_smart_nvme(drive);
                        let sev = match verdict {
                            StorageHealthVerdict::HardwareFailureRiskNoFsck => {
                                FindingSeverity::Critical
                            }
                            StorageHealthVerdict::CableErrorOnly => FindingSeverity::Warning,
                            _ => FindingSeverity::Info,
                        };
                        return make_probe_result(
                            entry,
                            status,
                            sev,
                            if status == DiagnosisStatus::Indeterminate {
                                Some(detail.clone())
                            } else {
                                None
                            },
                            vec![
                                EvidenceItem {
                                    key: "drive_model".into(),
                                    label: "Primary storage drive".into(),
                                    value: drive.model.clone(),
                                    numeric_metric: None,
                                },
                                EvidenceItem {
                                    key: "smart_verdict".into(),
                                    label: "SMART / NVMe status".into(),
                                    value: detail,
                                    numeric_metric: None,
                                },
                            ],
                            if status == DiagnosisStatus::Confirmed {
                                entry.repair.clone()
                            } else {
                                None
                            },
                            start,
                        );
                    }
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("SMART/NVMe drive probe applies to Windows.".into()),
                    vec![],
                    None,
                    start,
                )
            }

            "phase5.audio.profile_check" => {
                if let Some(ref sys) = self.win_sys {
                    let (status, detail) = evaluate_audio_bluetooth(sys);
                    return make_probe_result(
                        entry,
                        status,
                        if status == DiagnosisStatus::Confirmed {
                            FindingSeverity::Warning
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        vec![
                            EvidenceItem {
                                key: "audio_service_enabled".into(),
                                label: "Windows Audio service (Audiosrv)".into(),
                                value: sys.audio_service_enabled.to_string(),
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "bluetooth_service_enabled".into(),
                                label: "Bluetooth Support service (bthserv)".into(),
                                value: sys.bluetooth_service_enabled.to_string(),
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "audio_verdict".into(),
                                label: "Evaluation".into(),
                                value: detail,
                                numeric_metric: None,
                            },
                        ],
                        if status == DiagnosisStatus::Confirmed {
                            entry.repair.clone()
                        } else {
                            None
                        },
                        start,
                    );
                }
                if self.android_snap.is_some() {
                    return make_probe_result(
                        entry,
                        DiagnosisStatus::Rejected,
                        FindingSeverity::Info,
                        None,
                        vec![EvidenceItem {
                            key: "android_audio_note".into(),
                            label: "Android volume & Bluetooth audio".into(),
                            value: "Use Settings.Panel volume control or Bluetooth device profile settings.".into(),
                            numeric_metric: None,
                        }],
                        None,
                        start,
                    );
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("Audio probe unavailable on this platform.".into()),
                    vec![],
                    None,
                    start,
                )
            }

            "phase5.system.fast_startup" => {
                if let Some(ref sys) = self.win_sys {
                    let (status, detail) = evaluate_fast_startup(&sys.fast_startup);
                    return make_probe_result(
                        entry,
                        status,
                        if status == DiagnosisStatus::Confirmed {
                            FindingSeverity::Warning
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        vec![
                            EvidenceItem {
                                key: "hiberboot_enabled".into(),
                                label: "Fast Startup (HiberbootEnabled)".into(),
                                value: sys.fast_startup.hiberboot_enabled.to_string(),
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "kernel_uptime_hours".into(),
                                label: "Kernel uptime".into(),
                                value: format!("{:.1} hours", sys.fast_startup.uptime_hours),
                                numeric_metric: Some(sys.fast_startup.uptime_hours),
                            },
                            EvidenceItem {
                                key: "fast_startup_verdict".into(),
                                label: "Evaluation".into(),
                                value: detail,
                                numeric_metric: None,
                            },
                        ],
                        if status == DiagnosisStatus::Confirmed {
                            entry.repair.clone()
                        } else {
                            None
                        },
                        start,
                    );
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("Fast Startup check applies to Windows.".into()),
                    vec![],
                    None,
                    start,
                )
            }

            "phase5.hardware.thermal_filter" => {
                if let Some(ref sys) = self.win_sys {
                    let (status, genuine, detail) = evaluate_thermal_3_stage(&sys.thermal_events);
                    return make_probe_result(
                        entry,
                        status,
                        if status == DiagnosisStatus::Confirmed {
                            FindingSeverity::Critical
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        vec![
                            EvidenceItem {
                                key: "thermal_genuine_events".into(),
                                label: "Confirmed post-boot AC thermal events".into(),
                                value: genuine.to_string(),
                                numeric_metric: Some(genuine as f64),
                            },
                            EvidenceItem {
                                key: "thermal_verdict".into(),
                                label: "3-Stage Filter Evaluation".into(),
                                value: detail,
                                numeric_metric: None,
                            },
                        ],
                        None,
                        start,
                    );
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("Thermal 3-stage Event 37/105 filter applies to Windows.".into()),
                    vec![],
                    None,
                    start,
                )
            }

            "phase5.storage.disk_wu" => {
                if let Some(ref sys) = self.win_sys {
                    let (status, detail) = evaluate_disk_and_wu(&sys.disk_and_wu);
                    return make_probe_result(
                        entry,
                        status,
                        if status == DiagnosisStatus::Confirmed {
                            FindingSeverity::Warning
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        vec![
                            EvidenceItem {
                                key: "system_drive_free_gb".into(),
                                label: "C: free space".into(),
                                value: format!(
                                    "{:.1} GB / {:.0} GB",
                                    sys.disk_and_wu.system_drive_free_gb,
                                    sys.disk_and_wu.system_drive_total_gb
                                ),
                                numeric_metric: Some(sys.disk_and_wu.system_drive_free_gb),
                            },
                            EvidenceItem {
                                key: "temp_and_cbs_mb".into(),
                                label: "Temp & CBS.log footprint".into(),
                                value: format!(
                                    "Temp={:.1} MB, CBS.log={:.1} MB",
                                    sys.disk_and_wu.temp_dir_mb, sys.disk_and_wu.cbs_log_mb
                                ),
                                numeric_metric: Some(sys.disk_and_wu.temp_dir_mb),
                            },
                            EvidenceItem {
                                key: "disk_wu_verdict".into(),
                                label: "Evaluation".into(),
                                value: detail,
                                numeric_metric: None,
                            },
                        ],
                        None,
                        start,
                    );
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("Windows disk & Update service check applies to Windows.".into()),
                    vec![],
                    None,
                    start,
                )
            }

            "phase5.system.bsod_restarts" => {
                if let Some(ref sys) = self.win_sys {
                    let (status, detail) = evaluate_bsod_restarts(sys);
                    return make_probe_result(
                        entry,
                        status,
                        if status == DiagnosisStatus::Confirmed {
                            FindingSeverity::Warning
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        vec![
                            EvidenceItem {
                                key: "bsod_bugcheck_count".into(),
                                label: "BugCheck 1001 / Kernel-Power 41".into(),
                                value: format!(
                                    "BugCheck={}, Kernel-Power 41={}",
                                    sys.bsod_bugcheck_1001_count, sys.unexpected_power_41_count
                                ),
                                numeric_metric: Some(
                                    (sys.bsod_bugcheck_1001_count + sys.unexpected_power_41_count)
                                        as f64,
                                ),
                            },
                            EvidenceItem {
                                key: "bsod_verdict".into(),
                                label: "Evaluation".into(),
                                value: detail,
                                numeric_metric: None,
                            },
                        ],
                        None,
                        start,
                    );
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("BSOD Event Log check applies to Windows.".into()),
                    vec![],
                    None,
                    start,
                )
            }

            "phase5.system.slow_boot" => {
                if let Some(ref sys) = self.win_sys {
                    let (status, detail) = evaluate_slow_boot(sys);
                    return make_probe_result(
                        entry,
                        status,
                        if status == DiagnosisStatus::Confirmed {
                            FindingSeverity::Warning
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        vec![
                            EvidenceItem {
                                key: "startup_items_count".into(),
                                label: "Startup Run entries (HKCU+HKLM)".into(),
                                value: format!(
                                    "{} ({})",
                                    sys.startup_items_count,
                                    sys.startup_items_preview.join(", ")
                                ),
                                numeric_metric: Some(sys.startup_items_count as f64),
                            },
                            EvidenceItem {
                                key: "slow_boot_verdict".into(),
                                label: "Evaluation".into(),
                                value: detail,
                                numeric_metric: None,
                            },
                        ],
                        None,
                        start,
                    );
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("Startup Run check applies to Windows.".into()),
                    vec![],
                    None,
                    start,
                )
            }

            "phase5.security.posture" => {
                if let Some(ref sys) = self.win_sys {
                    let (status, detail) = evaluate_security_posture(sys);
                    return make_probe_result(
                        entry,
                        status,
                        if status == DiagnosisStatus::Confirmed {
                            FindingSeverity::Warning
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        vec![
                            EvidenceItem {
                                key: "firewall_profiles".into(),
                                label: "Windows Firewall (Domain/Private/Public)".into(),
                                value: format!(
                                    "{}/{}/{}",
                                    sys.firewall_domain_enabled,
                                    sys.firewall_private_enabled,
                                    sys.firewall_public_enabled
                                ),
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "defender_secure_boot".into(),
                                label: "Defender & UEFI Secure Boot".into(),
                                value: format!(
                                    "Defender={}, SecureBoot={:?}",
                                    sys.defender_service_enabled, sys.secure_boot_enabled
                                ),
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "security_verdict".into(),
                                label: "Evaluation".into(),
                                value: detail,
                                numeric_metric: None,
                            },
                        ],
                        None,
                        start,
                    );
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("Windows security posture check applies to Windows.".into()),
                    vec![],
                    None,
                    start,
                )
            }

            "phase5.hardware.device_manager" => {
                if let Some(ref sys) = self.win_sys {
                    let status = if sys.problem_devices_count > 0 {
                        DiagnosisStatus::Confirmed
                    } else {
                        DiagnosisStatus::Rejected
                    };
                    return make_probe_result(
                        entry,
                        status,
                        if sys.problem_devices_count > 0 {
                            FindingSeverity::Warning
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        vec![EvidenceItem {
                            key: "problem_devices_count".into(),
                            label: "Problem devices (PCI/USB ConfigFlags)".into(),
                            value: if sys.problem_devices_count == 0 {
                                "0 problem devices".into()
                            } else {
                                format!(
                                    "{}: {}",
                                    sys.problem_devices_count,
                                    sys.problem_devices_preview.join(", ")
                                )
                            },
                            numeric_metric: Some(sys.problem_devices_count as f64),
                        }],
                        None,
                        start,
                    );
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("Device Manager check applies to Windows.".into()),
                    vec![],
                    None,
                    start,
                )
            }

            "phase5.hardware.battery_storage" => {
                if let Some(snap) = self.android_snap {
                    let free_gb = snap
                        .storage_free_bytes
                        .map(|b| b as f64 / (1024.0 * 1024.0 * 1024.0));
                    let total_gb = snap
                        .storage_total_bytes
                        .map(|b| b as f64 / (1024.0 * 1024.0 * 1024.0));
                    let low_storage = match (free_gb, total_gb) {
                        (Some(f), Some(t)) if t > 0.0 => (f / t) < 0.10 || f < 2.0,
                        _ => false,
                    };
                    let bad_bat = matches!(
                        snap.battery_health.as_deref(),
                        Some("Overheat" | "Dead" | "OverVoltage")
                    );
                    let confirmed = low_storage || bad_bat;
                    return make_probe_result(
                        entry,
                        if confirmed {
                            DiagnosisStatus::Confirmed
                        } else {
                            DiagnosisStatus::Rejected
                        },
                        if confirmed {
                            FindingSeverity::Warning
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        vec![
                            EvidenceItem {
                                key: "android_battery_health".into(),
                                label: "Android battery".into(),
                                value: format!(
                                    "{}% (health={})",
                                    snap.battery_percent
                                        .map(|p| p.to_string())
                                        .unwrap_or_else(|| "n/a".into()),
                                    snap.battery_health.as_deref().unwrap_or("Unknown")
                                ),
                                numeric_metric: snap.battery_percent.map(|p| p as f64),
                            },
                            EvidenceItem {
                                key: "android_storage_free_gb".into(),
                                label: "Android internal storage".into(),
                                value: match (free_gb, total_gb) {
                                    (Some(f), Some(t)) => format!("{f:.1} GB / {t:.1} GB free"),
                                    _ => "Unavailable".into(),
                                },
                                numeric_metric: free_gb,
                            },
                        ],
                        None,
                        start,
                    );
                }
                if let Some(ref sys) = self.win_sys {
                    return make_probe_result(
                        entry,
                        DiagnosisStatus::Rejected,
                        FindingSeverity::Info,
                        None,
                        vec![EvidenceItem {
                            key: "windows_battery".into(),
                            label: "Battery status".into(),
                            value: format!(
                                "{} charging={:?} minutes_remaining={:?} wear={}",
                                battery_verdict(
                                    sys.battery_present,
                                    sys.battery_percent,
                                    sys.battery_charging,
                                    sys.battery_wear_percent,
                                ),
                                sys.battery_charging,
                                sys.battery_minutes_remaining,
                                sys.battery_wear_percent
                                    .map(|w| format!("{w:.0}%"))
                                    .unwrap_or_else(|| "not reported by OS".into())
                            ),
                            numeric_metric: sys.battery_percent.map(|p| p as f64),
                        }],
                        None,
                        start,
                    );
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("Battery & storage overview unavailable.".into()),
                    vec![],
                    None,
                    start,
                )
            }

            "phase5.storage.backup_space" => {
                if let Some(ref sys) = self.win_sys {
                    let verdict = backup_verdict(
                        sys.disk_and_wu.system_drive_free_gb,
                        sys.disk_and_wu.system_drive_total_gb,
                        sys.backup_configured,
                    );
                    let low = sys.disk_and_wu.system_drive_free_gb < 10.0;
                    let no_backup = sys.backup_configured == Some(false);
                    let status = if low || no_backup {
                        DiagnosisStatus::Confirmed
                    } else {
                        DiagnosisStatus::Rejected
                    };
                    return make_probe_result(
                        entry,
                        status,
                        if status == DiagnosisStatus::Confirmed {
                            FindingSeverity::Warning
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        vec![
                            EvidenceItem {
                                key: "free_space_gb".into(),
                                label: "Free space on system drive".into(),
                                value: format!(
                                    "{:.1} GB of {:.0} GB free",
                                    sys.disk_and_wu.system_drive_free_gb,
                                    sys.disk_and_wu.system_drive_total_gb
                                ),
                                numeric_metric: Some(sys.disk_and_wu.system_drive_free_gb),
                            },
                            EvidenceItem {
                                key: "backup_configured".into(),
                                label: "Backup (File History)".into(),
                                value: format!("{:?}", sys.backup_configured),
                                numeric_metric: None,
                            },
                            EvidenceItem {
                                key: "backup_verdict".into(),
                                label: "Evaluation".into(),
                                value: verdict,
                                numeric_metric: None,
                            },
                        ],
                        None,
                        start,
                    );
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("Backup & free-space check applies to Windows in this build.".into()),
                    vec![],
                    None,
                    start,
                )
            }

            "phase5.privacy.camera_mic" => {
                if let Some(ref sys) = self.win_sys {
                    let (status, detail) = evaluate_camera_mic(sys);
                    return make_probe_result(
                        entry,
                        status,
                        if status == DiagnosisStatus::Confirmed {
                            FindingSeverity::Warning
                        } else {
                            FindingSeverity::Info
                        },
                        None,
                        vec![
                            EvidenceItem {
                                key: "camera_privacy".into(),
                                label: "Camera permission & active apps".into(),
                                value: format!(
                                    "allowed={:?}, active=[{}]",
                                    sys.camera_global_allowed,
                                    sys.camera_active_apps.join(", ")
                                ),
                                numeric_metric: Some(sys.camera_active_apps.len() as f64),
                            },
                            EvidenceItem {
                                key: "mic_privacy".into(),
                                label: "Microphone permission & active apps".into(),
                                value: format!(
                                    "allowed={:?}, active=[{}]",
                                    sys.mic_global_allowed,
                                    sys.mic_active_apps.join(", ")
                                ),
                                numeric_metric: Some(sys.mic_active_apps.len() as f64),
                            },
                            EvidenceItem {
                                key: "camera_mic_verdict".into(),
                                label: "Evaluation".into(),
                                value: detail,
                                numeric_metric: None,
                            },
                        ],
                        None,
                        start,
                    );
                }
                make_probe_result(
                    entry,
                    DiagnosisStatus::Passthrough,
                    FindingSeverity::Info,
                    Some("Camera/microphone ConsentStore check applies to Windows.".into()),
                    vec![],
                    None,
                    start,
                )
            }

            _ => make_probe_result(
                entry,
                DiagnosisStatus::Passthrough,
                FindingSeverity::Info,
                Some("Registered in catalog; subsystem probe lands in Phases 5–6.".into()),
                vec![],
                None,
                start,
            ),
        }
    }
}

struct DemoFixtureExecutor {
    mode: RunMode,
    profile_remediated: bool,
}

impl ProbeExecutor for DemoFixtureExecutor {
    fn execute(&self, entry: &CatalogEntry, _env: &EnvironmentContext) -> ProbeResult {
        match self.mode {
            RunMode::DemoShortCircuit => {
                if entry.id == "phase1.link.interface_state" {
                    return ProbeResult {
                        probe_id: entry.id.clone(),
                        phase: entry.phase,
                        domain: entry.domain,
                        frequency: entry.frequency,
                        status: DiagnosisStatus::Confirmed,
                        severity: FindingSeverity::Critical,
                        title_key: entry.title_key.clone(),
                        cause_key: entry.cause_key.clone(),
                        remediation_key: entry.remediation_key.clone(),
                        indeterminate_reason: None,
                        evidence: vec![
                            EvidenceItem {
                                key: "oper_status".into(),
                                label: "Adapter operational status".into(),
                                value: "Down (No carrier / Wi-Fi disconnected)".into(),
                                numeric_metric: Some(1.0),
                            },
                            EvidenceItem {
                                key: "packet_loss_pct".into(),
                                label: "Gateway probe loss".into(),
                                value: "100%".into(),
                                numeric_metric: Some(100.0),
                            },
                        ],
                        repair: entry.repair.clone(),
                        duration_ms: 4,
                    };
                }
            }
            RunMode::DemoWorseningTrend => {
                if entry.id == "phase2.vpn.kill_switch" && !self.profile_remediated {
                    return ProbeResult {
                        probe_id: entry.id.clone(),
                        phase: entry.phase,
                        domain: entry.domain,
                        frequency: entry.frequency,
                        status: DiagnosisStatus::Confirmed,
                        severity: FindingSeverity::Warning,
                        title_key: entry.title_key.clone(),
                        cause_key: entry.cause_key.clone(),
                        remediation_key: entry.remediation_key.clone(),
                        indeterminate_reason: None,
                        evidence: vec![EvidenceItem {
                            key: "stale_routes".into(),
                            label: "Residual kill-switch routes".into(),
                            value: "2 active stale routes".into(),
                            numeric_metric: Some(2.0),
                        }],
                        repair: entry.repair.clone(),
                        duration_ms: 5,
                    };
                }
                if entry.id == "phase5.storage.smart_trend" {
                    return ProbeResult {
                        probe_id: entry.id.clone(),
                        phase: entry.phase,
                        domain: entry.domain,
                        frequency: entry.frequency,
                        status: DiagnosisStatus::Confirmed,
                        severity: FindingSeverity::Critical,
                        title_key: entry.title_key.clone(),
                        cause_key: entry.cause_key.clone(),
                        remediation_key: entry.remediation_key.clone(),
                        indeterminate_reason: None,
                        evidence: vec![EvidenceItem {
                            key: "smart_attr_197".into(),
                            label: "SMART 197 Current Pending Sectors (fixture)".into(),
                            value: "14 sectors (up from 2)".into(),
                            numeric_metric: Some(14.0),
                        }],
                        repair: entry.repair.clone(),
                        duration_ms: 6,
                    };
                }
                if entry.id == "phase3.connectivity.dns_cache" {
                    return ProbeResult {
                        probe_id: entry.id.clone(),
                        phase: entry.phase,
                        domain: entry.domain,
                        frequency: entry.frequency,
                        status: DiagnosisStatus::Confirmed,
                        severity: FindingSeverity::Warning,
                        title_key: entry.title_key.clone(),
                        cause_key: entry.cause_key.clone(),
                        remediation_key: entry.remediation_key.clone(),
                        indeterminate_reason: None,
                        evidence: vec![EvidenceItem {
                            key: "stale_dns_entries".into(),
                            label: "Stale resolver cache entries (fixture)".into(),
                            value: "6 stale records".into(),
                            numeric_metric: Some(6.0),
                        }],
                        repair: entry.repair.clone(),
                        duration_ms: 3,
                    };
                }
            }
            _ => {}
        }

        let baseline_metric = if entry.id == "phase5.storage.smart_trend" {
            Some(2.0)
        } else {
            None
        };

        ProbeResult {
            probe_id: entry.id.clone(),
            phase: entry.phase,
            domain: entry.domain,
            frequency: entry.frequency,
            status: DiagnosisStatus::Rejected,
            severity: FindingSeverity::Info,
            title_key: entry.title_key.clone(),
            cause_key: entry.cause_key.clone(),
            remediation_key: entry.remediation_key.clone(),
            indeterminate_reason: None,
            evidence: vec![EvidenceItem {
                key: if entry.id == "phase5.storage.smart_trend" {
                    "smart_attr_197".into()
                } else {
                    "fixture_status".into()
                },
                label: if entry.id == "phase5.storage.smart_trend" {
                    "SMART 197 Current Pending Sectors (fixture)".into()
                } else {
                    "Check status".into()
                },
                value: if entry.id == "phase5.storage.smart_trend" {
                    "2 sectors (baseline)".into()
                } else {
                    "No issue detected".into()
                },
                numeric_metric: baseline_metric,
            }],
            repair: None,
            duration_ms: 2,
        }
    }
}

#[tauri::command]
fn get_catalog() -> Vec<CatalogEntry> {
    default_catalog()
}

#[tauri::command]
fn get_environment_context(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<EnvironmentContext, String> {
    let (env, _) = collect_live_environment(&app, &state)?;
    if let Ok(store) = state.store.lock() {
        let _ = store.record_environment_snapshot(&env);
    }
    Ok(env)
}

#[tauri::command]
fn run_cascade(
    app: AppHandle,
    mode: RunMode,
    target_domain: ProblemDomain,
    state: State<'_, AppState>,
) -> Result<CascadeRun, String> {
    let (env, android_snap) = collect_live_environment(&app, &state)?;
    let engine = CascadeEngine::new(default_catalog());

    let profile_remediated = state
        .store
        .lock()
        .ok()
        .and_then(|s| s.get_setting("demo_repair_profile").ok().flatten())
        .map(|v| v == "remediated")
        .unwrap_or(false);

    let run = match mode {
        RunMode::FullCascade | RunMode::ProblemPicker => {
            let exec =
                LiveCascadeExecutor::new(state.platform.as_ref(), &env, android_snap.as_ref());
            let progress_app = app.clone();
            let r = engine.run_with_progress(mode, target_domain, env, &exec, &mut |progress| {
                let _ = progress_app.emit("cascade-progress", progress);
            });
            if let Ok(mut guard) = state.last_captive_portal_url.lock() {
                *guard = exec.detected_portal_url();
            }
            r
        }
        RunMode::DemoShortCircuit | RunMode::DemoHealthy | RunMode::DemoWorseningTrend => {
            let exec = DemoFixtureExecutor {
                mode: mode.clone(),
                profile_remediated,
            };
            let progress_app = app.clone();
            engine.run_with_progress(mode, target_domain, env, &exec, &mut |progress| {
                let _ = progress_app.emit("cascade-progress", progress);
            })
        }
    };

    if let Ok(store) = state.store.lock() {
        let _ = store.save_cascade_run(&run);
    }

    Ok(run)
}

#[tauri::command]
fn list_diagnostic_runs(
    limit: usize,
    state: State<'_, AppState>,
) -> Result<Vec<StoredRunSummary>, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    store
        .list_cascade_runs(limit.clamp(1, 50))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_diagnostic_run(
    id: String,
    state: State<'_, AppState>,
) -> Result<Option<CascadeRun>, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    store.get_cascade_run(&id).map_err(|e| e.to_string())
}

#[tauri::command]
fn diff_diagnostic_runs(
    older_id: String,
    newer_id: String,
    state: State<'_, AppState>,
) -> Result<Option<RunDiff>, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    store
        .diff_stored_runs(&older_id, &newer_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn execute_repair_action(
    app: AppHandle,
    action_id: String,
    confirmed: bool,
    state: State<'_, AppState>,
) -> Result<RepairExecutionOutcome, String> {
    let (env, _) = collect_live_environment(&app, &state)?;
    let store = state.store.lock().map_err(|e| e.to_string())?;

    let outcome = match action_id.as_str() {
        // Class 1 (Live Windows): Native Win32 DnsFlushResolverCache (RR_NORISK, zero admin)
        "repair.norisk.flush_dns" => execute_guarded_repair(
            "repair.norisk.flush_dns",
            "repair.dns.flush.title",
            RepairRisk::NoRisk,
            env.management_mode,
            false,
            true,
            "resolver_cache_populated".into(),
            "{}".into(),
            None,
            || {
                let msg = state
                    .platform
                    .flush_dns_cache()
                    .map_err(|e| e.to_string())?;
                Ok((
                    "dns_cache_flushed".to_string(),
                    serde_json::json!({ "result": msg }).to_string(),
                    msg,
                ))
            },
            || true,
        )
        .map_err(|e| e.to_string())?,

        // Class 1 (Live): Open detected captive portal URL in browser (RR_NORISK)
        "repair.norisk.open_captive_portal" => {
            let portal_url = state
                .last_captive_portal_url
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .unwrap_or_else(|| "http://www.msftconnecttest.com/redirect".to_string());
            execute_guarded_repair(
                "repair.norisk.open_captive_portal",
                "repair.captive.open.title",
                RepairRisk::NoRisk,
                env.management_mode,
                false,
                true,
                "captive_portal_unauthenticated".into(),
                serde_json::json!({ "url": portal_url }).to_string(),
                None,
                || {
                    if env.platform == sondakit_core::PlatformKind::Android {
                        let res = app
                            .sondakit_android()
                            .open_settings_panel("internet".to_string())?;
                        Ok((
                            res.action_used.clone(),
                            serde_json::json!({ "action": res.action_used }).to_string(),
                            res.note,
                        ))
                    } else {
                        let opened = state
                            .platform
                            .open_external_url(&portal_url)
                            .map_err(|e| e.to_string())?;
                        Ok((
                            opened.clone(),
                            serde_json::json!({ "openedUrl": opened }).to_string(),
                            format!("Opened captive portal sign-in page ({opened})."),
                        ))
                    }
                },
                || true,
            )
            .map_err(|e| e.to_string())?
        }

        // Class 1: RR_NORISK (automatic, non-persistent, zero data-loss risk)
        "repair.demo.flush_session_cache" => {
            let before = store
                .get_setting("session_cache_state")
                .map_err(|e| e.to_string())?
                .unwrap_or_else(|| "warm".to_string());
            execute_guarded_repair(
                "repair.demo.flush_session_cache",
                "repair.norisk.cache.title",
                RepairRisk::NoRisk,
                env.management_mode,
                false,
                false,
                before,
                "{\"cache\":\"warm\"}".into(),
                None,
                || {
                    let ts = Utc::now().to_rfc3339();
                    store
                        .set_setting("session_cache_state", &format!("flushed:{ts}"))
                        .map_err(|e| e.to_string())?;
                    Ok((
                        format!("flushed:{ts}"),
                        format!("{{\"flushedAt\":\"{ts}\"}}"),
                        "Transient local cache flushed safely (RR_NORISK).".to_string(),
                    ))
                },
                || {
                    store
                        .get_setting("session_cache_state")
                        .ok()
                        .flatten()
                        .map(|v| v.starts_with("flushed:"))
                        .unwrap_or(false)
                },
            )
            .map_err(|e| e.to_string())?
        }

        // Class 2: RR_ROLLBACK (guided, requires confirmation + persistent rollback + verification)
        "repair.demo.guided_config" => {
            let before = store
                .get_setting("demo_repair_profile")
                .map_err(|e| e.to_string())?
                .unwrap_or_else(|| "baseline".to_string());
            let before_json = serde_json::json!({ "profile": before }).to_string();
            execute_guarded_repair(
                "repair.demo.guided_config",
                "repair.guided.demo.title",
                RepairRisk::Rollback,
                env.management_mode,
                false,
                confirmed,
                before,
                before_json,
                None,
                || {
                    store
                        .set_setting("demo_repair_profile", "remediated")
                        .map_err(|e| e.to_string())?;
                    Ok((
                        "remediated".to_string(),
                        "{\"profile\":\"remediated\"}".to_string(),
                        "Guided configuration applied and saved to Rollback Center (RR_ROLLBACK)."
                            .to_string(),
                    ))
                },
                || {
                    store
                        .get_setting("demo_repair_profile")
                        .ok()
                        .flatten()
                        .as_deref()
                        == Some("remediated")
                },
            )
            .map_err(|e| e.to_string())?
        }

        // Class 3: RR_NOROLLBACK (navigated to native OS settings panel)
        "repair.demo.navigated_network"
        | "repair.navigated.restart_required"
        | "repair.navigated.backup_disk" => {
            let target = match action_id.as_str() {
                "repair.navigated.restart_required" => "windowsupdate",
                _ => "internet",
            };
            execute_guarded_repair(
                &action_id,
                "repair.link.nav.title",
                RepairRisk::NoRollback,
                env.management_mode,
                false,
                true,
                "user_navigation_required".into(),
                "{}".into(),
                None,
                || {
                    if env.platform == sondakit_core::PlatformKind::Android {
                        let res = app
                            .sondakit_android()
                            .open_settings_panel(target.to_string())?;
                        Ok((
                            res.action_used.clone(),
                            serde_json::json!({ "action": res.action_used }).to_string(),
                            res.note,
                        ))
                    } else if action_id == "repair.navigated.backup_disk" {
                        Ok((
                            "hardware_backup_banner".to_string(),
                            "{\"guidance\":\"backup_first_no_fsck\"}".to_string(),
                            "Hardware fault cannot be fixed in software. Follow backup guidance."
                                .to_string(),
                        ))
                    } else {
                        let uri = state
                            .platform
                            .open_os_settings(target)
                            .map_err(|e| e.to_string())?;
                        Ok((
                            uri.clone(),
                            serde_json::json!({ "uri": uri }).to_string(),
                            format!("Opened native OS settings ({uri})."),
                        ))
                    }
                },
                || true,
            )
            .map_err(|e| e.to_string())?
        }

        _ => return Err(format!("Unknown repair action: {action_id}")),
    };

    let _ = store.record_audit(&outcome.audit_record);
    if let Some(ref rb) = outcome.rollback_entry {
        let _ = store.save_rollback_entry(rb);
    }

    Ok(outcome)
}

#[tauri::command]
fn revert_rollback_entry(
    rollback_id: String,
    state: State<'_, AppState>,
) -> Result<RepairExecutionOutcome, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    let entry = store
        .get_rollback_entry(&rollback_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Rollback entry not found: {rollback_id}"))?;

    if entry.reverted_at.is_some() {
        return Err("This change was already reverted.".to_string());
    }

    let outcome = match entry.action_id.as_str() {
        "repair.demo.guided_config" => {
            let target_profile =
                serde_json::from_str::<serde_json::Value>(&entry.before_payload_json)
                    .ok()
                    .and_then(|v| v.get("profile").and_then(|p| p.as_str()).map(String::from))
                    .unwrap_or_else(|| "baseline".to_string());
            execute_guarded_rollback(
                &entry,
                || {
                    store
                        .set_setting("demo_repair_profile", &target_profile)
                        .map_err(|e| e.to_string())?;
                    Ok((
                        target_profile.clone(),
                        format!("Restored demo_repair_profile to '{target_profile}'."),
                    ))
                },
                || {
                    store
                        .get_setting("demo_repair_profile")
                        .ok()
                        .flatten()
                        .as_deref()
                        == Some(target_profile.as_str())
                },
            )
            .map_err(|e| e.to_string())?
        }
        "spike.uac.hklm_marker" => execute_guarded_rollback(
            &entry,
            || {
                let res = state
                    .platform
                    .execute_uac_spike("rollback")
                    .map_err(|e| e.to_string())?;
                Ok((res.after_state, res.message))
            },
            || {
                state
                    .platform
                    .read_uac_spike_status()
                    .map(|s| s.current_state == "not_present")
                    .unwrap_or(false)
            },
        )
        .map_err(|e| e.to_string())?,
        other => return Err(format!("Unsupported rollback action: {other}")),
    };

    let _ = store.record_audit(&outcome.audit_record);
    if outcome.verified {
        let _ = store.mark_rollback_reverted(&entry.id);
    }

    Ok(outcome)
}

#[tauri::command]
fn run_phase1_spike_reads(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Phase1SpikePayload, String> {
    let (sqlite_ok, snapshot_count) = match state.store.lock() {
        Ok(store) => match store.count_snapshots() {
            Ok(c) => (true, c),
            Err(_) => (false, 0),
        },
        Err(_) => (false, 0),
    };

    let (android_snapshot, android_bridge_note) = match app
        .sondakit_android()
        .get_environment_snapshot()
    {
        Ok(snap) => (
            Some(snap),
            "Connected to internal SondakitAndroidPlugin (ConnectivityManager + BatteryManager)."
                .to_string(),
        ),
        Err(note) => (None, note),
    };

    let (network_read_ok, network_adapters, network_read_note) = match state
        .platform
        .read_network_interfaces()
    {
        Ok(adapters) => (
            true,
            adapters,
            "Read natively via Win32 IP Helper API (GetAdaptersAddresses) without admin rights."
                .to_string(),
        ),
        Err(err) => {
            if let Some(ref snap) = android_snapshot {
                let summary = NetworkAdapterSummary {
                    name: if snap.interface_name.is_empty() {
                        snap.active_transport.clone()
                    } else {
                        snap.interface_name.clone()
                    },
                    description: format!(
                        "{} (validated={}, metered={}, captivePortal={}, privateDns={})",
                        snap.active_transport,
                        snap.is_validated,
                        snap.is_metered,
                        snap.has_captive_portal,
                        snap.private_dns_server
                            .as_deref()
                            .unwrap_or(if snap.private_dns_active {
                                "auto"
                            } else {
                                "off"
                            })
                    ),
                    interface_type: snap.active_transport.clone(),
                    oper_status: if snap.is_validated {
                        "Validated".to_string()
                    } else {
                        "Connected".to_string()
                    },
                    ipv4_addresses: snap
                        .link_addresses
                        .iter()
                        .filter(|a| !a.contains(':'))
                        .cloned()
                        .collect(),
                    ipv6_addresses: snap
                        .link_addresses
                        .iter()
                        .filter(|a| a.contains(':'))
                        .cloned()
                        .collect(),
                    dns_servers: snap.dns_servers.clone(),
                    mtu: snap.mtu,
                    dhcp_enabled: None,
                };
                (
                    true,
                    vec![summary],
                    "Read natively via Android Kotlin ConnectivityManager (sandbox-safe)."
                        .to_string(),
                )
            } else {
                (false, vec![], err.to_string())
            }
        }
    };

    let (event_log_read_ok, recent_events, event_log_note) =
        match state.platform.read_recent_system_events(8) {
            Ok(events) => (
                true,
                events,
                "Read natively via Win32 Event Log API (System channel) without admin rights."
                    .to_string(),
            ),
            Err(err) => (false, vec![], err.to_string()),
        };

    let uac_status = state
        .platform
        .read_uac_spike_status()
        .unwrap_or(UacSpikeStatus {
            supported: false,
            registry_path: String::new(),
            value_name: String::new(),
            current_state: "unsupported".to_string(),
            requires_uac: false,
        });

    Ok(Phase1SpikePayload {
        sqlite_ok,
        sqlite_path: state.paths.db_path.display().to_string(),
        storage_mode: format!("{:?}", state.paths.mode),
        snapshot_count,
        network_read_ok,
        network_read_note,
        network_adapters,
        event_log_read_ok,
        event_log_note,
        recent_events,
        uac_status,
        android_snapshot,
        android_bridge_note,
    })
}

#[tauri::command]
fn run_uac_spike_action(
    action: String,
    confirmed: bool,
    state: State<'_, AppState>,
) -> Result<UacSpikeOutcome, String> {
    let env = state
        .platform
        .collect_environment(state.paths.mode, state.paths.data_dir.display().to_string())
        .map_err(|e| e.to_string())?;

    let before = state
        .platform
        .read_uac_spike_status()
        .map_err(|e| e.to_string())?;

    validate_repair_gate(
        RepairRisk::Rollback,
        env.management_mode,
        false,
        confirmed,
        !before.current_state.is_empty(),
        None,
    )
    .map_err(|e| e.to_string())?;

    let outcome = state
        .platform
        .execute_uac_spike(&action)
        .map_err(|e| e.to_string())?;

    if let Ok(store) = state.store.lock() {
        let audit = AuditRecord {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            action_id: format!("spike.uac.{action}"),
            risk: RepairRisk::Rollback,
            actor: "user_confirmed_uac".to_string(),
            before_state: outcome.before_state.clone(),
            after_state: outcome.after_state.clone(),
            outcome: if outcome.verified_by_non_admin_read {
                "verified_ok".to_string()
            } else {
                "verification_mismatch".to_string()
            },
            verification_passed: Some(outcome.verified_by_non_admin_read),
        };
        let _ = store.record_audit(&audit);

        if action == "apply" && outcome.verified_by_non_admin_read {
            let rb = RollbackEntry {
                id: Uuid::new_v4().to_string(),
                created_at: Utc::now(),
                action_id: "spike.uac.hklm_marker".to_string(),
                title_key: "spike.uac.title".to_string(),
                before_payload_json: serde_json::json!({ "state": outcome.before_state })
                    .to_string(),
                after_payload_json: serde_json::json!({ "state": outcome.after_state }).to_string(),
                reverted_at: None,
            };
            let _ = store.save_rollback_entry(&rb);
        } else if action == "rollback" && outcome.verified_by_non_admin_read {
            if let Ok(entries) = store.list_rollback_entries() {
                for entry in entries
                    .into_iter()
                    .filter(|e| e.action_id == "spike.uac.hklm_marker" && e.reverted_at.is_none())
                {
                    let _ = store.mark_rollback_reverted(&entry.id);
                }
            }
        }
    }

    Ok(outcome)
}

#[tauri::command]
fn open_android_settings_panel(
    app: AppHandle,
    panel: String,
) -> Result<SettingsPanelResponse, String> {
    app.sondakit_android().open_settings_panel(panel)
}

#[tauri::command]
fn request_android_permission(
    app: AppHandle,
    permission: String,
) -> Result<PermissionResponse, String> {
    app.sondakit_android()
        .request_diagnostic_permission(permission)
}

#[tauri::command]
fn probe_printer_by_ip(ip: String) -> Result<PrinterIpProbeResult, String> {
    let parsed: IpAddr = ip
        .trim()
        .parse()
        .map_err(|_| format!("Invalid IP address: '{ip}'"))?;
    Ok(probe_printer_ip(parsed, Duration::from_millis(800)))
}

#[tauri::command]
fn send_printer_raw_test_page(ip: String) -> Result<String, String> {
    let parsed: IpAddr = ip
        .trim()
        .parse()
        .map_err(|_| format!("Invalid IP address: '{ip}'"))?;
    send_raw_test_page(parsed, Duration::from_millis(1500))
}

#[tauri::command]
fn discover_android_ipp_printers(app: AppHandle) -> Result<AndroidIppDiscoveryResponse, String> {
    app.sondakit_android().discover_ipp_printers()
}

#[tauri::command]
fn toggle_android_foreground_service(
    app: AppHandle,
    active: bool,
    label: Option<String>,
) -> Result<ForegroundServiceResponse, String> {
    app.sondakit_android()
        .toggle_foreground_service(active, label)
}

#[tauri::command]
fn run_toolbox_tool(
    app: AppHandle,
    tool_id: String,
    target: Option<String>,
    state: State<'_, AppState>,
) -> Result<ToolRunRecord, String> {
    let (env, android_snap) = collect_live_environment(&app, &state)?;
    let target_clean = target.unwrap_or_default().trim().to_string();

    let (status, target_used, summary, details_val) = match tool_id.as_str() {
        "printer_ip" => {
            let ip_str = if target_clean.is_empty() {
                return Err("Please enter a printer IP address (e.g. 192.168.1.50).".into());
            } else {
                target_clean.clone()
            };
            let parsed: IpAddr = ip_str
                .parse()
                .map_err(|_| format!("Invalid IP address: '{ip_str}'"))?;
            let res = probe_printer_ip(parsed, Duration::from_millis(800));
            let st = if res.port_9100_raw_open || res.port_631_ipp_open {
                if res.snmp_reachable {
                    "ok"
                } else {
                    "warn"
                }
            } else {
                "err"
            };
            (
                st.to_string(),
                ip_str,
                res.summary.clone(),
                serde_json::to_value(&res).unwrap_or_default(),
            )
        }
        "printer_raw_test" => {
            let ip_str = if target_clean.is_empty() {
                return Err("Please enter a printer IP address for RAW test page.".into());
            } else {
                target_clean.clone()
            };
            let parsed: IpAddr = ip_str
                .parse()
                .map_err(|_| format!("Invalid IP address: '{ip_str}'"))?;
            match send_raw_test_page(parsed, Duration::from_millis(1500)) {
                Ok(msg) => (
                    "ok".into(),
                    ip_str,
                    msg.clone(),
                    serde_json::json!({ "message": msg }),
                ),
                Err(err) => (
                    "err".into(),
                    ip_str,
                    err.clone(),
                    serde_json::json!({ "error": err }),
                ),
            }
        }
        "dual_stack" => {
            let adapters = state.platform.read_network_interfaces().unwrap_or_default();
            let has_v6 = adapters
                .iter()
                .filter(|a| a.interface_type != "Loopback" && a.oper_status == "Up")
                .flat_map(|a| a.ipv6_addresses.iter())
                .any(|ip| is_global_ipv6(ip))
                || android_snap
                    .as_ref()
                    .map(|s| s.link_addresses.iter().any(|ip| is_global_ipv6(ip)))
                    .unwrap_or(false);
            let ds = run_dual_stack_tcp_probe(has_v6, Duration::from_millis(1200));
            let st = if ds.happy_eyeballs_masking_suspected {
                "warn"
            } else if ds.ipv4_ok {
                "ok"
            } else {
                "err"
            };
            let summary = format!(
                "IPv4 (1.1.1.1:443): {} | IPv6: {} (global IPv6 assigned={})",
                ds.ipv4_latency_ms
                    .map(|m| format!("{m} ms"))
                    .unwrap_or_else(|| "Failed".into()),
                ds.ipv6_latency_ms
                    .map(|m| format!("{m} ms"))
                    .unwrap_or_else(|| if has_v6 {
                        "Failed (blackhole)".into()
                    } else {
                        "Not assigned".into()
                    }),
                has_v6
            );
            (
                st.into(),
                "1.1.1.1 / 2606:4700:4700::1111".into(),
                summary,
                serde_json::to_value(&ds).unwrap_or_default(),
            )
        }
        "pmtud" => {
            if env.platform != sondakit_core::PlatformKind::Windows {
                (
                    "warn".into(),
                    "1.1.1.1".into(),
                    "Binary ICMP Don't-Fragment MTU finder requires Windows IcmpSendEcho (restricted in Android sandbox).".into(),
                    serde_json::json!({ "supported": false }),
                )
            } else {
                let pmtud = binary_search_path_mtu(1500, |payload| {
                    state
                        .platform
                        .send_icmp_df_probe(
                            Ipv4Addr::new(1, 1, 1, 1),
                            payload,
                            Duration::from_millis(600),
                        )
                        .unwrap_or(false)
                });
                let st = if matches!(
                    pmtud.status,
                    DiagnosisStatus::Confirmed | DiagnosisStatus::Indeterminate
                ) {
                    "warn"
                } else {
                    "ok"
                };
                (
                    st.into(),
                    "1.1.1.1".into(),
                    pmtud.detail.clone(),
                    serde_json::to_value(&pmtud).unwrap_or_default(),
                )
            }
        }
        "dns_compare" => {
            let domain = if target_clean.is_empty() {
                "cloudflare.com".to_string()
            } else {
                target_clean.clone()
            };
            let timeout = Duration::from_millis(1200);
            let adapters = state.platform.read_network_interfaces().unwrap_or_default();
            let sys_v4 = adapters
                .iter()
                .filter(|a| a.interface_type != "Loopback" && a.oper_status == "Up")
                .flat_map(|a| a.dns_servers.iter())
                .find_map(|s| s.parse::<Ipv4Addr>().ok());
            let pub_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
            let pub_a = query_dns_udp(pub_addr, &domain, DNS_TYPE_A, timeout);
            let pub_https = query_dns_udp(pub_addr, &domain, DNS_TYPE_HTTPS, timeout);
            let pub_merged = pub_a.map(|mut r| {
                if let Some(h) = pub_https {
                    r.has_https_record = r.has_https_record || h.has_https_record;
                }
                r
            });
            let (sys_label, sys_a, canary) = if let Some(ip) = sys_v4 {
                let addr = SocketAddr::new(IpAddr::V4(ip), 53);
                let a = query_dns_udp(addr, &domain, DNS_TYPE_A, timeout);
                let c = query_dns_udp(addr, "use-application-dns.net", DNS_TYPE_A, timeout)
                    .map(|r| r.rcode == 3)
                    .unwrap_or(false);
                (ip.to_string(), a, c)
            } else {
                ("none".into(), None, false)
            };
            let cmp = evaluate_dns_comparison(
                &domain,
                &sys_label,
                sys_a.as_ref(),
                pub_merged.as_ref(),
                canary,
            );
            let st = match cmp.status {
                DiagnosisStatus::Confirmed => "warn",
                DiagnosisStatus::Indeterminate => "err",
                _ => "ok",
            };
            (
                st.into(),
                domain,
                cmp.detail.clone(),
                serde_json::to_value(&cmp).unwrap_or_default(),
            )
        }
        "connection_quality" => {
            let target_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
            let q = run_connection_quality_probe(target_addr, 6, Duration::from_millis(1000));
            let st = if q.packet_loss_pct >= 20.0 {
                "err"
            } else if q.packet_loss_pct > 0.0 || q.jitter_ms.unwrap_or(0.0) > 25.0 {
                "warn"
            } else {
                "ok"
            };
            let summary = format!(
                "Avg {:.1} ms (min {:.1}, max {:.1}), jitter {:.1} ms, loss {:.0}% — {}",
                q.avg_ms.unwrap_or(0.0),
                q.min_ms.unwrap_or(0.0),
                q.max_ms.unwrap_or(0.0),
                q.jitter_ms.unwrap_or(0.0),
                q.packet_loss_pct,
                q.caveat
            );
            (
                st.into(),
                "1.1.1.1:443".into(),
                summary,
                serde_json::to_value(&q).unwrap_or_default(),
            )
        }
        "wol" => {
            let mac = if target_clean.is_empty() {
                return Err("Please enter a target MAC address (e.g. AA:BB:CC:DD:EE:FF).".into());
            } else {
                target_clean.clone()
            };
            let msg = send_wol_magic_packet(&mac)?;
            (
                "ok".into(),
                mac,
                msg.clone(),
                serde_json::json!({ "message": msg }),
            )
        }
        "hosts_path_smb" => {
            let hosts_path = if cfg!(target_os = "windows") {
                r"C:\Windows\System32\drivers\etc\hosts"
            } else {
                "/etc/hosts"
            };
            let hosts_content = std::fs::read_to_string(hosts_path).unwrap_or_default();
            let overrides = parse_hosts_overrides(&hosts_content);
            let path_val = std::env::var("PATH").unwrap_or_default();
            let sep = if cfg!(target_os = "windows") {
                ';'
            } else {
                ':'
            };
            let path_audit =
                audit_path_entries(&path_val, sep, |p| std::path::Path::new(p).exists());
            let smb_result = if !target_clean.is_empty() {
                Some(check_smb_445(&target_clean, Duration::from_millis(1000))?)
            } else {
                None
            };
            let has_warn = !overrides.is_empty()
                || !path_audit.missing_directories.is_empty()
                || matches!(smb_result, Some((false, _)));
            let mut summary = format!(
                "hosts overrides: {} | PATH entries: {} ({} duplicates, {} missing)",
                overrides.len(),
                path_audit.total_entries,
                path_audit.duplicate_entries.len(),
                path_audit.missing_directories.len()
            );
            if let Some((_, ref smb_msg)) = smb_result {
                summary.push_str(&format!(" | {smb_msg}"));
            }
            (
                if has_warn { "warn" } else { "ok" }.into(),
                if target_clean.is_empty() {
                    "Local hosts & PATH".into()
                } else {
                    target_clean.clone()
                },
                summary,
                serde_json::json!({
                    "hostsOverrides": overrides,
                    "pathAudit": path_audit,
                    "smbCheck": smb_result.map(|(ok, msg)| serde_json::json!({ "reachable": ok, "message": msg }))
                }),
            )
        }
        "ports_pid" => {
            let adapters = state.platform.read_network_interfaces().unwrap_or_default();
            match state
                .platform
                .collect_network_diagnostics(env.management_mode, &[], &adapters)
            {
                Ok(snap) => {
                    let v = evaluate_tcp_sockets(&snap.tcp_sockets, snap.ephemeral_port_range);
                    let st = if v.status == DiagnosisStatus::Confirmed {
                        "warn"
                    } else {
                        "ok"
                    };
                    let top_preview: Vec<_> = snap.tcp_sockets.iter().take(25).collect();
                    (
                        st.into(),
                        "Local TCP table".into(),
                        v.detail.clone(),
                        serde_json::json!({
                            "verdict": v,
                            "sampleSockets": top_preview
                        }),
                    )
                }
                Err(e) => (
                    "warn".into(),
                    "Local TCP table".into(),
                    format!("Per-PID TCP socket table unavailable on this platform: {e}"),
                    serde_json::json!({ "error": e.to_string() }),
                ),
            }
        }
        "pending_reboot" => {
            let pr = state
                .platform
                .read_pending_reboot()
                .map_err(|e| e.to_string())?;
            let sys = state.platform.collect_system_hw_diagnostics(&[]).ok();
            let st = if pr.pending { "warn" } else { "ok" };
            let summary = if !pr.supported {
                "Windows 5-source Pending Reboot check is Windows-only.".into()
            } else if pr.pending {
                format!(
                    "Pending reboot detected ({} of 5 sources): {}",
                    pr.sources_triggered.len(),
                    pr.sources_triggered.join(", ")
                )
            } else {
                "No pending Windows reboot flags (0 of 5 sources triggered).".into()
            };
            (
                st.into(),
                "Local OS".into(),
                summary,
                serde_json::json!({
                    "pendingReboot": pr,
                    "diskFreeGb": sys.as_ref().map(|s| s.disk_and_wu.system_drive_free_gb),
                    "diskTotalGb": sys.as_ref().map(|s| s.disk_and_wu.system_drive_total_gb),
                }),
            )
        }

        "internet_speed" => {
            let res = run_speed_test();
            let st = if res.download_mbps.is_none() {
                "err"
            } else if res.download_mbps.unwrap_or(0.0) < 10.0 {
                "warn"
            } else {
                "ok"
            };
            let history: Vec<serde_json::Value> = state
                .store
                .lock()
                .map(|store| {
                    store
                        .list_tool_runs(50)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|r| r.tool_id == "internet_speed")
                        .take(10)
                        .map(|r| {
                            serde_json::json!({
                                "at": r.created_at, "summary": r.summary, "status": r.status
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let summary = format!(
                "Down {} / Up {} / latency {} — {}",
                res.download_mbps
                    .map(|v| format!("{v:.1} Mbps"))
                    .unwrap_or_else(|| "n/a".into()),
                res.upload_mbps
                    .map(|v| format!("{v:.1} Mbps"))
                    .unwrap_or_else(|| "n/a".into()),
                res.latency_ms
                    .map(|v| format!("{v:.0} ms"))
                    .unwrap_or_else(|| "n/a".into()),
                res.verdict
            );
            let mut details = serde_json::to_value(&res).unwrap_or_default();
            details["history"] = serde_json::json!(history);
            (st.into(), res.server.clone(), summary, details)
        }
        "lan_scan" => {
            let adapters = state.platform.read_network_interfaces().unwrap_or_default();
            let local_ip = adapters
                .iter()
                .filter(|a| a.interface_type != "Loopback" && a.oper_status == "Up")
                .flat_map(|a| a.ipv4_addresses.iter())
                .find_map(|ip| ip.parse::<Ipv4Addr>().ok())
                .filter(|ip| ip.is_private());
            match local_ip {
                Some(ip) => {
                    let res = scan_lan(ip);
                    let st = if res.devices.is_empty() { "warn" } else { "ok" };
                    let summary = res.verdict.clone();
                    (
                        st.into(),
                        res.subnet.clone(),
                        summary,
                        serde_json::to_value(&res).unwrap_or_default(),
                    )
                }
                None => (
                    "warn".into(),
                    "LAN".into(),
                    "No private IPv4 address found, LAN scan needs a local network connection."
                        .into(),
                    serde_json::json!({ "supported": false }),
                ),
            }
        }
        "startup_impact" | "battery_power" | "security_overview" | "backup_space"
        | "disk_health" => {
            let sys = state.platform.collect_system_hw_diagnostics(&[]).ok();
            match sys {
                Some(sys) => {
                    let (summary, details, st) = match tool_id.as_str() {
                        "startup_impact" => {
                            let (status, detail) = evaluate_slow_boot(&sys);
                            (
                                detail,
                                serde_json::json!({
                                    "count": sys.startup_items_count,
                                    "items": sys.startup_items_detailed,
                                }),
                                if status == DiagnosisStatus::Confirmed { "warn" } else { "ok" },
                            )
                        }
                        "battery_power" => (
                            battery_verdict(sys.battery_present, sys.battery_percent, sys.battery_charging, sys.battery_wear_percent),
                            serde_json::json!({
                                "present": sys.battery_present,
                                "percent": sys.battery_percent,
                                "charging": sys.battery_charging,
                                "minutesRemaining": sys.battery_minutes_remaining,
                                "wearPercent": sys.battery_wear_percent,
                                "wearNote": "Wear is shown only when the OS reports it; Windows standard power status does not expose wear without elevation/vendor data."
                            }),
                            if sys.battery_present && sys.battery_percent.map(|p| p <= 15).unwrap_or(false) { "warn" } else { "ok" },
                        ),
                        "security_overview" => {
                            let (status, detail) = evaluate_security_posture(&sys);
                            (
                                detail,
                                serde_json::json!({
                                    "firewallDomain": sys.firewall_domain_enabled,
                                    "firewallPrivate": sys.firewall_private_enabled,
                                    "firewallPublic": sys.firewall_public_enabled,
                                    "defenderService": sys.defender_service_enabled,
                                    "defenderRealtime": sys.defender_realtime_enabled,
                                    "bitlockerSystemDrive": sys.bitlocker_system_drive,
                                    "secureBoot": sys.secure_boot_enabled,
                                }),
                                if status == DiagnosisStatus::Confirmed { "warn" } else { "ok" },
                            )
                        }
                        "backup_space" => (
                            backup_verdict(sys.disk_and_wu.system_drive_free_gb, sys.disk_and_wu.system_drive_total_gb, sys.backup_configured),
                            serde_json::json!({
                                "freeGb": sys.disk_and_wu.system_drive_free_gb,
                                "totalGb": sys.disk_and_wu.system_drive_total_gb,
                                "backupConfigured": sys.backup_configured,
                            }),
                            if sys.backup_configured == Some(false) || sys.disk_and_wu.system_drive_free_gb < 10.0 { "warn" } else { "ok" },
                        ),
                        _ => {
                            let mut parts = Vec::new();
                            let mut worst = "ok";
                            for drive in &sys.smart_drives {
                                let (status, _verdict, msg) = evaluate_smart_nvme(drive);
                                if status == DiagnosisStatus::Confirmed { worst = "err"; }
                                else if status == DiagnosisStatus::Indeterminate && worst == "ok" { worst = "warn"; }
                                parts.push(msg);
                            }
                            (
                                parts.join(" "),
                                serde_json::json!({ "drives": sys.smart_drives }),
                                worst,
                            )
                        }
                    };
                    (st.into(), "Local system".into(), summary, details)
                }
                None => (
                    "warn".into(),
                    "Local system".into(),
                    "System overview is available on Windows in this build; on Android use the cascade battery/storage check.".into(),
                    serde_json::json!({ "supported": false }),
                ),
            }
        }
        other => return Err(format!("Unknown toolbox tool: '{other}'")),
    };

    let record = ToolRunRecord {
        id: Uuid::new_v4().to_string(),
        created_at: Utc::now(),
        tool_id,
        target: target_used,
        status,
        summary,
        details_json: serde_json::to_string_pretty(&details_val).unwrap_or_else(|_| "{}".into()),
    };

    if let Ok(store) = state.store.lock() {
        let _ = store.save_tool_run(&record);
    }

    Ok(record)
}

#[tauri::command]
fn generate_report_preview(
    run_id: String,
    options: AnonymizeOptions,
    state: State<'_, AppState>,
) -> Result<RenderedReportExport, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    let run = store
        .get_cascade_run(&run_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Diagnostic run not found: {run_id}"))?;
    Ok(build_report_export(
        &run,
        &options,
        env!("CARGO_PKG_VERSION"),
    ))
}

#[tauri::command]
fn save_report_files(
    run_id: String,
    options: AnonymizeOptions,
    state: State<'_, AppState>,
) -> Result<Vec<String>, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    let run = store
        .get_cascade_run(&run_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Diagnostic run not found: {run_id}"))?;
    let rendered = build_report_export(&run, &options, env!("CARGO_PKG_VERSION"));
    let reports_dir = state.paths.data_dir.join("reports");
    std::fs::create_dir_all(&reports_dir).map_err(|e| e.to_string())?;
    let html_path = reports_dir.join(format!("{}.html", rendered.suggested_basename));
    let json_path = reports_dir.join(format!("{}.json", rendered.suggested_basename));
    let pdf_path = reports_dir.join(format!("{}.pdf", rendered.suggested_basename));
    std::fs::write(&html_path, rendered.html_content).map_err(|e| e.to_string())?;
    std::fs::write(&json_path, rendered.json_content).map_err(|e| e.to_string())?;
    std::fs::write(&pdf_path, render_pdf_report(&rendered.bundle)).map_err(|e| e.to_string())?;
    Ok(vec![
        pdf_path.display().to_string(),
        html_path.display().to_string(),
        json_path.display().to_string(),
    ])
}

#[tauri::command]
fn import_technician_report(json_content: String) -> Result<ReportBundle, String> {
    parse_imported_report(&json_content)
}

#[tauri::command]
fn share_report_android(
    app: AppHandle,
    title: String,
    content: String,
) -> Result<ShareReportResponse, String> {
    app.sondakit_android().share_report_text(title, content)
}

#[tauri::command]
fn list_tool_runs(limit: usize, state: State<'_, AppState>) -> Result<Vec<ToolRunRecord>, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    store
        .list_tool_runs(limit.clamp(1, 50))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_storage_state(state: State<'_, AppState>) -> Result<StorageStatePayload, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    let theme = store
        .get_setting("theme")
        .map_err(|e| e.to_string())?
        .unwrap_or_else(|| "light".to_string());
    let view_mode = store
        .get_setting("viewMode")
        .map_err(|e| e.to_string())?
        .unwrap_or_else(|| "simple".to_string());
    let demo_repair_profile = store
        .get_setting("demo_repair_profile")
        .map_err(|e| e.to_string())?
        .unwrap_or_else(|| "baseline".to_string());
    let snapshots = store.list_recent_snapshots(10).map_err(|e| e.to_string())?;
    let runs = store.list_cascade_runs(20).map_err(|e| e.to_string())?;
    let tool_runs = store.list_tool_runs(20).map_err(|e| e.to_string())?;
    let audit_log = store.list_recent_audit(25).map_err(|e| e.to_string())?;
    let rollback_entries = store.list_rollback_entries().map_err(|e| e.to_string())?;

    Ok(StorageStatePayload {
        theme,
        view_mode,
        storage_mode: format!("{:?}", state.paths.mode),
        db_path: state.paths.db_path.display().to_string(),
        demo_repair_profile,
        snapshots,
        runs,
        tool_runs,
        audit_log,
        rollback_entries,
    })
}

#[tauri::command]
fn save_ui_preference(
    key: String,
    value: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    if key != "theme" && key != "viewMode" {
        return Err(format!("Unsupported preference key: {key}"));
    }
    let store = state.store.lock().map_err(|e| e.to_string())?;
    store.set_setting(&key, &value).map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_sondakit_android::init())
        .setup(|app| {
            let exe_path = std::env::current_exe().ok();
            let is_portable = exe_path
                .as_deref()
                .map(sondakit_storage::is_portable_exe)
                .unwrap_or(false);
            let fallback_dir = if is_portable {
                PathBuf::from("./data")
            } else {
                app.path()
                    .app_local_data_dir()
                    .unwrap_or_else(|_| PathBuf::from("./data"))
            };
            let paths =
                sondakit_storage::resolve_storage_paths_for_exe(exe_path.as_deref(), &fallback_dir);

            let store =
                LocalStore::open(&paths.db_path).or_else(|_| LocalStore::open_in_memory())?;
            let platform = create_platform_adapter();

            let mut win_builder =
                WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()));
            #[cfg(not(target_os = "android"))]
            {
                win_builder = win_builder
                    .title("Sondakit")
                    .inner_size(1180.0, 780.0)
                    .min_inner_size(360.0, 580.0)
                    .resizable(true);
            }
            #[cfg(target_os = "windows")]
            if let Some(ref webview_dir) = paths.webview_cache_dir {
                let _ = std::fs::create_dir_all(webview_dir);
                win_builder = win_builder.data_directory(webview_dir.clone());
            }
            win_builder.build()?;

            app.manage(AppState {
                store: Mutex::new(store),
                paths,
                platform,
                last_captive_portal_url: Mutex::new(None),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_catalog,
            get_environment_context,
            run_cascade,
            list_diagnostic_runs,
            get_diagnostic_run,
            diff_diagnostic_runs,
            execute_repair_action,
            revert_rollback_entry,
            run_phase1_spike_reads,
            run_uac_spike_action,
            open_android_settings_panel,
            request_android_permission,
            discover_android_ipp_printers,
            probe_printer_by_ip,
            send_printer_raw_test_page,
            run_toolbox_tool,
            list_tool_runs,
            generate_report_preview,
            save_report_files,
            import_technician_report,
            share_report_android,
            toggle_android_foreground_service,
            get_storage_state,
            save_ui_preference,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Sondakit application");
}

#[cfg(test)]
mod phase3_live_tests {
    use super::*;

    #[cfg(target_os = "windows")]
    #[test]
    fn live_phase3_network_cascade_runs_non_admin_and_populates_phases_0_to_4() {
        use sondakit_core::StorageMode;

        let platform = create_platform_adapter();
        let env = platform
            .collect_environment(StorageMode::Portable, "./data".into())
            .expect("collect_environment should succeed");
        let exec = LiveCascadeExecutor::new(platform.as_ref(), &env, None);
        let engine = CascadeEngine::new(default_catalog());
        let run = engine.run(RunMode::FullCascade, ProblemDomain::All, env, &exec);

        assert_eq!(run.phases.len(), 6);
        let all_results: Vec<&ProbeResult> =
            run.phases.iter().flat_map(|p| p.results.iter()).collect();
        assert!(all_results
            .iter()
            .any(|r| r.probe_id == "phase0.env.context"));
        assert!(all_results
            .iter()
            .any(|r| r.probe_id == "phase1.link.interface_state"));

        // If link is up (not short-circuited), Phase 1–4 Windows probes must execute with evidence
        if run.root_cause_probe_id.is_none() {
            for expected_id in [
                "phase1.ipv4.arp_conflict",
                "phase2.vpn.kill_switch",
                "phase2.proxy.desync",
                "phase3.captive_portal.ncsi",
                "phase3.ipv6.happy_eyeballs",
                "phase3.mtu.pmtud_blackhole",
                "phase3.sockets.tw_cw",
                "phase4.dns.split_resolution",
                "phase4.time.clock_skew",
                "phase4.trust.rootca_llmnr",
            ] {
                let found = all_results
                    .iter()
                    .find(|r| r.probe_id == expected_id)
                    .unwrap_or_else(|| panic!("expected probe {expected_id} to run"));
                assert!(
                    !found.evidence.is_empty(),
                    "probe {expected_id} should attach structured evidence"
                );
            }
        }
    }

    #[test]
    fn android_sandbox_cascade_runs_with_honest_limits_and_no_false_alarms() {
        use sondakit_core::{PlatformKind, StorageMode};
        use sondakit_platform::android::AndroidAdapter;

        let adapter = AndroidAdapter;
        let env = adapter
            .collect_environment(StorageMode::Installed, "/data/sondakit".into())
            .expect("AndroidAdapter::collect_environment must succeed");
        assert_eq!(env.platform, PlatformKind::Android);
        assert!(env.platform_limits.len() >= 3);

        let snap = AndroidEnvironmentSnapshot {
            android_release: "16".into(),
            sdk_int: 36,
            device_model: "Pixel Test".into(),
            battery_percent: Some(82),
            charging: Some(false),
            power_source: "battery".into(),
            battery_health: Some("Good".into()),
            storage_total_bytes: Some(128_000_000_000),
            storage_free_bytes: Some(64_000_000_000),
            is_work_or_mdm_managed: false,
            active_transport: "Wi-Fi".into(),
            is_vpn_active: false,
            is_validated: true,
            is_metered: false,
            has_captive_portal: false,
            interface_name: "wlan0".into(),
            dns_servers: vec!["1.1.1.1".into()],
            private_dns_active: false,
            private_dns_server: None,
            http_proxy: None,
            link_addresses: vec!["192.168.1.44/24".into()],
            mtu: Some(1500),
            wifi_ssid: Some("HomeWiFi".into()),
            wifi_rssi_dbm: Some(-56),
            wifi_link_speed_mbps: Some(433),
            wifi_strongest_neighbor_dbm: Some(-52),
            wifi_scan_budget_remaining: 4,
            nearby_wifi_granted: true,
            local_network_granted: true,
            foreground_service_running: false,
        };

        let exec = LiveCascadeExecutor::new(&adapter, &env, Some(&snap));
        let engine = CascadeEngine::new(default_catalog());
        let run = engine.run(RunMode::FullCascade, ProblemDomain::All, env, &exec);

        let all_results: Vec<&ProbeResult> =
            run.phases.iter().flat_map(|p| p.results.iter()).collect();
        // Android-only sandbox probe ran with scan budget & permission evidence
        let sandbox = all_results
            .iter()
            .find(|r| r.probe_id == "phase0.android.sandbox")
            .expect("phase0.android.sandbox must run on Android");
        assert!(sandbox
            .evidence
            .iter()
            .any(|e| e.key == "android_wifi_scan_budget"));
        // Windows-only probes (ARP, PMTUD) MUST transparently report Passthrough on Android
        let arp = all_results
            .iter()
            .find(|r| r.probe_id == "phase1.ipv4.arp_conflict")
            .expect("phase1.ipv4.arp_conflict should be present as Passthrough");
        assert_eq!(arp.status, DiagnosisStatus::Passthrough);
        let pmtud = all_results
            .iter()
            .find(|r| r.probe_id == "phase3.mtu.pmtud_blackhole")
            .expect("phase3.mtu.pmtud_blackhole should be present as Passthrough");
        assert_eq!(pmtud.status, DiagnosisStatus::Passthrough);
        // Android Wi-Fi sticky check ran cleanly without false alarm at -56 dBm
        let wifi = all_results
            .iter()
            .find(|r| r.probe_id == "phase1.wifi.sticky_interference")
            .expect("phase1.wifi.sticky_interference must run on Android");
        assert_eq!(wifi.status, DiagnosisStatus::Rejected);
    }

    #[test]
    fn catalog_contains_all_phase3_network_domains() {
        let catalog = default_catalog();
        for id in [
            "phase1.link.interface_state",
            "phase1.wifi.sticky_interference",
            "phase1.eth.eee_duplex",
            "phase1.ipv4.arp_conflict",
            "phase2.vpn.kill_switch",
            "phase2.proxy.desync",
            "phase3.captive_portal.ncsi",
            "phase3.ipv6.happy_eyeballs",
            "phase3.mtu.pmtud_blackhole",
            "phase3.sockets.tw_cw",
            "phase4.dns.split_resolution",
            "phase4.time.clock_skew",
            "phase4.trust.rootca_llmnr",
        ] {
            assert!(
                catalog.iter().any(|c| c.id == id),
                "catalog missing required Phase 3 probe {id}"
            );
        }
    }
}
