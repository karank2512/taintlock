use std::process::ExitCode;

fn main() -> ExitCode {
    match taintlock::cli::run_from_env() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("taintlock: {}", err);
            ExitCode::FAILURE
        }
    }
}
