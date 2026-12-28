#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    #[cfg(target_os = "windows")]
    {
        let args: Vec<String> = std::env::args().collect();
        if args.len() >= 4 && args[1] == "--sondakit-uac-spike" {
            let action = &args[2];
            let result_path = std::path::PathBuf::from(&args[3]);
            if let Err(err) =
                sondakit_platform::windows::run_elevated_uac_spike_helper(action, &result_path)
            {
                eprintln!("Sondakit elevated spike helper failed: {err}");
                std::process::exit(1);
            }
            return;
        }

        // Enforce USB zero-trace portable mode for WebView2 cache when `sondakit.portable` is present.
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                if dir.join(sondakit_storage::PORTABLE_MARKER_FILE).exists() {
                    let webview_dir = dir.join("data").join("webview2");
                    let _ = std::fs::create_dir_all(&webview_dir);
                    std::env::set_var("WEBVIEW2_USER_DATA_FOLDER", &webview_dir);
                }
            }
        }
    }

    sondakit_app_lib::run();
}
