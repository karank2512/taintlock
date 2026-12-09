use std::panic;
use std::process::ExitCode;

fn install_safe_panic_hook() {
    panic::set_hook(Box::new(|info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_else(|| "unknown".to_string());
        eprintln!(
            "taintlock: fatal internal error at {} (details redacted to prevent secret leakage)",
            loc
        );
    }));
}

fn main() -> ExitCode {
    install_safe_panic_hook();
    match taintlock::cli::run_from_env() {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("taintlock: {}", err);
            ExitCode::FAILURE
        }
    }
}
