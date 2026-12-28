use serde::{Deserialize, Serialize};

/// Default-on anonymization flags for Phase 8 HTML + JSON technician reports.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AnonymizeOptions {
    pub redact_usernames: bool,
    pub redact_file_paths: bool,
    pub redact_serial_numbers: bool,
    pub redact_public_ips: bool,
    pub redact_wifi_identifiers: bool,
}

impl Default for AnonymizeOptions {
    fn default() -> Self {
        Self {
            redact_usernames: true,
            redact_file_paths: true,
            redact_serial_numbers: true,
            redact_public_ips: true,
            redact_wifi_identifiers: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anonymization_is_enabled_by_default() {
        let opts = AnonymizeOptions::default();
        assert!(opts.redact_usernames);
        assert!(opts.redact_file_paths);
        assert!(opts.redact_serial_numbers);
        assert!(opts.redact_public_ips);
        assert!(opts.redact_wifi_identifiers);
    }
}
