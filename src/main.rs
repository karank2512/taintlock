use std::process::ExitCode;

fn main() -> ExitCode {
    match taintlock::cli::run_from_env() {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("taintlock: {}", err);
            ExitCode::FAILURE
        }
    }
}
