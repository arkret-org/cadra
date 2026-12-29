#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    match cadra::delivery::worker::run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            use cadra::delivery::UploadError;
            // Never print a server's problem text, the endpoint or a signing input.
            match error.downcast_ref::<UploadError>() {
                Some(UploadError::Rejected { status, .. }) => {
                    eprintln!("Cadra upload rejected HTTP {status}");
                }
                Some(UploadError::Transport { timeout, connect }) => {
                    eprintln!("Cadra upload transport failed timeout={timeout} connect={connect}");
                }
                Some(UploadError::Protocol(_)) => eprintln!("Cadra upload protocol error"),
                None => match error.downcast_ref::<cadra::delivery::worker::WorkerExitReason>() {
                    Some(reason) => eprintln!("Cadra refused recording ({reason})"),
                    None => eprintln!("Cadra refused or could not complete the recording"),
                },
            }
            std::process::ExitCode::FAILURE
        }
    }
}
