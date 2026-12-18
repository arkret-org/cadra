#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    match cadra::delivery::worker::run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("Cadra refused or could not complete the recording");
            std::process::ExitCode::FAILURE
        }
    }
}
