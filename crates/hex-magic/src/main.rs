use std::{
    env, fs,
    io::{self, BufWriter, Write},
    path::PathBuf,
    process::ExitCode,
};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let usage = "usage: hex-magic scan <pe_path> [--markdown <report.md | ->]";
    let mut args = env::args_os().skip(1);
    if args.next().as_deref() != Some("scan".as_ref()) {
        return Err(usage.into());
    }
    let input = PathBuf::from(args.next().ok_or(usage)?);
    let output = match args.next() {
        None => None,
        Some(flag) if flag == "--markdown" => Some(PathBuf::from(args.next().ok_or(usage)?)),
        _ => return Err(usage.into()),
    };
    if args.next().is_some() {
        return Err(usage.into());
    }
    let data = fs::read(&input).map_err(|e| format!("{}: {e}", input.display()))?;
    let profile = hex_magic::scan(&data)?;
    let name = input.file_name().ok_or(usage)?.to_string_lossy();
    if let Some(path) = output {
        if path.as_os_str() == "-" {
            profile.summary(io::stderr().lock())?;
            profile.markdown(&name, io::stdout().lock())?;
            return Ok(());
        }
        if path.exists() && path.canonicalize()? == input.canonicalize()? {
            return Err("report path matches input".into());
        }
        let mut report = BufWriter::new(fs::File::create(path)?);
        profile.markdown(&name, &mut report)?;
        report.flush()?;
    }
    profile.summary(io::stdout().lock())?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hex-magic: {e}");
            ExitCode::FAILURE
        }
    }
}
