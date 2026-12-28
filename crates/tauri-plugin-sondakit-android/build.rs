const COMMANDS: &[&str] = &[
    "get_environment_snapshot",
    "open_settings_panel",
    "toggle_foreground_service",
];

fn main() {
    tauri_plugin::Builder::new(COMMANDS)
        .android_path("android")
        .build();
}
