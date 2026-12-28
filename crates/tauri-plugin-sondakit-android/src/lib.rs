use serde::{Deserialize, Serialize};
use tauri::{
    plugin::{Builder, TauriPlugin},
    Manager, Runtime,
};

#[cfg(target_os = "android")]
const PLUGIN_IDENTIFIER: &str = "org.sondakit.android";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidEnvironmentSnapshot {
    pub android_release: String,
    pub sdk_int: u32,
    pub device_model: String,
    pub battery_percent: Option<u8>,
    pub charging: Option<bool>,
    pub power_source: String,
    #[serde(default)]
    pub battery_health: Option<String>,
    #[serde(default)]
    pub storage_total_bytes: Option<u64>,
    #[serde(default)]
    pub storage_free_bytes: Option<u64>,
    pub is_work_or_mdm_managed: bool,
    pub active_transport: String,
    #[serde(default)]
    pub is_vpn_active: bool,
    pub is_validated: bool,
    pub is_metered: bool,
    pub has_captive_portal: bool,
    pub interface_name: String,
    pub dns_servers: Vec<String>,
    pub private_dns_active: bool,
    pub private_dns_server: Option<String>,
    #[serde(default)]
    pub http_proxy: Option<String>,
    pub link_addresses: Vec<String>,
    pub mtu: Option<u32>,
    #[serde(default)]
    pub wifi_ssid: Option<String>,
    #[serde(default)]
    pub wifi_rssi_dbm: Option<i32>,
    #[serde(default)]
    pub wifi_link_speed_mbps: Option<u32>,
    #[serde(default)]
    pub wifi_strongest_neighbor_dbm: Option<i32>,
    #[serde(default)]
    pub wifi_scan_budget_remaining: u8,
    #[serde(default)]
    pub nearby_wifi_granted: bool,
    #[serde(default)]
    pub local_network_granted: bool,
    pub foreground_service_running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidIppDiscoveryResponse {
    pub printers: Vec<String>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionRequest {
    pub permission: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionResponse {
    pub granted: bool,
    pub requested: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsPanelRequest {
    pub panel: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsPanelResponse {
    pub opened: bool,
    pub action_used: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareReportRequest {
    pub title: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareReportResponse {
    pub shared: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForegroundServiceRequest {
    pub active: bool,
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForegroundServiceResponse {
    pub running: bool,
    pub note: String,
}

#[cfg(target_os = "android")]
pub struct SondakitAndroid<R: Runtime>(tauri::plugin::PluginHandle<R>);

#[cfg(not(target_os = "android"))]
pub struct SondakitAndroid<R: Runtime>(std::marker::PhantomData<fn() -> R>);

impl<R: Runtime> SondakitAndroid<R> {
    pub fn get_environment_snapshot(&self) -> Result<AndroidEnvironmentSnapshot, String> {
        #[cfg(target_os = "android")]
        {
            self.0
                .run_mobile_plugin("getEnvironmentSnapshot", ())
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            Err("Android native bridge is only available on Android".to_string())
        }
    }

    pub fn discover_ipp_printers(&self) -> Result<AndroidIppDiscoveryResponse, String> {
        #[cfg(target_os = "android")]
        {
            self.0
                .run_mobile_plugin("discoverIppPrinters", ())
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            Ok(AndroidIppDiscoveryResponse {
                printers: vec![],
                note: "Android NsdManager mDNS discovery applies only on Android devices.".into(),
            })
        }
    }

    pub fn request_diagnostic_permission(
        &self,
        permission: String,
    ) -> Result<PermissionResponse, String> {
        #[cfg(target_os = "android")]
        {
            self.0
                .run_mobile_plugin(
                    "requestDiagnosticPermission",
                    PermissionRequest { permission },
                )
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = permission;
            Ok(PermissionResponse {
                granted: false,
                requested: false,
                note: "Android runtime permissions apply only on Android devices.".to_string(),
            })
        }
    }

    pub fn open_settings_panel(&self, panel: String) -> Result<SettingsPanelResponse, String> {
        #[cfg(target_os = "android")]
        {
            self.0
                .run_mobile_plugin("openSettingsPanel", SettingsPanelRequest { panel })
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            Ok(SettingsPanelResponse {
                opened: false,
                action_used: format!("desktop_noop:{panel}"),
                note: "Android Settings.Panel is only available on Android devices.".to_string(),
            })
        }
    }

    pub fn share_report_text(
        &self,
        title: String,
        content: String,
    ) -> Result<ShareReportResponse, String> {
        #[cfg(target_os = "android")]
        {
            self.0
                .run_mobile_plugin("shareReportText", ShareReportRequest { title, content })
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = (title, content);
            Ok(ShareReportResponse {
                shared: false,
                note: "Android system share sheet is only available on Android devices.".into(),
            })
        }
    }

    pub fn toggle_foreground_service(
        &self,
        active: bool,
        label: Option<String>,
    ) -> Result<ForegroundServiceResponse, String> {
        #[cfg(target_os = "android")]
        {
            self.0
                .run_mobile_plugin(
                    "toggleForegroundService",
                    ForegroundServiceRequest { active, label },
                )
                .map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = (active, label);
            Ok(ForegroundServiceResponse {
                running: false,
                note: "Android Foreground Service is only available on Android devices.".to_string(),
            })
        }
    }
}

pub trait SondakitAndroidExt<R: Runtime> {
    fn sondakit_android(&self) -> &SondakitAndroid<R>;
}

impl<R: Runtime, T: Manager<R>> SondakitAndroidExt<R> for T {
    fn sondakit_android(&self) -> &SondakitAndroid<R> {
        self.state::<SondakitAndroid<R>>().inner()
    }
}

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("sondakit-android")
        .setup(|app, api| {
            #[cfg(target_os = "android")]
            {
                let handle =
                    api.register_android_plugin(PLUGIN_IDENTIFIER, "SondakitAndroidPlugin")?;
                app.manage(SondakitAndroid(handle));
            }
            #[cfg(not(target_os = "android"))]
            {
                let _ = api;
                app.manage(SondakitAndroid::<R>(std::marker::PhantomData));
            }
            Ok(())
        })
        .build()
}
