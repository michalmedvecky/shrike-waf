//! `shrikectl`: the command line client of the Shrike admin API.

fn main() {
    let code = shrikectl::run(
        std::env::args_os(),
        &shrikectl::Host::system(),
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
    );
    std::process::exit(code);
}
