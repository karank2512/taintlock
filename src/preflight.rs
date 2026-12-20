//! Report prerequisites without starting or claiming active confinement.

use crate::error::{Result, TaintLockError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Report {
    control: &'static str,
    availability: Availability,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Availability {
    PrerequisitePresent,
    RuntimeCheckRequired,
    Unavailable,
}

impl Report {
    fn for_platform(os: &str, seatbelt_present: bool) -> Self {
        let (control, availability) = match os {
            "macos" if seatbelt_present => ("seatbelt", Availability::PrerequisitePresent),
            "macos" => ("seatbelt", Availability::Unavailable),
            "linux" => ("landlock", Availability::RuntimeCheckRequired),
            _ => ("kernel_confinement", Availability::Unavailable),
        };
        Self {
            control,
            availability,
        }
    }

    fn require_prerequisite(self) -> Result<()> {
        if self.availability == Availability::Unavailable {
            return Err(TaintLockError::Sandbox(format!(
                "{} is unavailable; no command was started",
                self.control
            )));
        }
        Ok(())
    }

    fn describe(self) -> String {
        let status = match self.availability {
            Availability::PrerequisitePresent => "launcher found; enforcement not checked",
            Availability::RuntimeCheckRequired => {
                "checked by the launcher before the target command; not checked here"
            }
            Availability::Unavailable => "unavailable",
        };
        format!("{}: {}", self.control, status)
    }
}

fn host_report() -> Report {
    let os = std::env::consts::OS;
    let seatbelt_present = os == "macos" && std::path::Path::new("/usr/bin/sandbox-exec").is_file();
    Report::for_platform(os, seatbelt_present)
}

pub(crate) fn report_host() -> (String, Result<()>) {
    let report = host_report();
    (report.describe(), report.require_prerequisite())
}

pub(crate) fn require_host_prerequisite() -> Result<()> {
    host_report().require_prerequisite()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_seatbelt_or_unsupported_platform_refuses() {
        for (os, launcher) in [("macos", false), ("other", true)] {
            let report = Report::for_platform(os, launcher);
            assert!(report.require_prerequisite().is_err());
            assert!(report.describe().ends_with("unavailable"));
        }
    }

    #[test]
    fn launcher_presence_does_not_claim_active_enforcement() {
        let report = Report::for_platform("macos", true);
        assert!(report.require_prerequisite().is_ok());
        assert!(report.describe().contains("enforcement not checked"));
    }

    #[test]
    fn linux_defers_to_the_existing_launcher_check() {
        let report = Report::for_platform("linux", false);
        assert!(report.require_prerequisite().is_ok());
        assert!(report.describe().contains("not checked here"));
    }
}
