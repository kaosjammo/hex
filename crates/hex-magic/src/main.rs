use std::{
    env, fs,
    io::{self, BufWriter, Write},
    path::PathBuf,
    process::ExitCode,
    time::Instant,
};

const USAGE: &str = "usage: hex-magic scan <pe_path> [--markdown <report.md | ->]
       hex-magic aot <pe_path> -o <out.hexpack> [--max-functions N] [--charm-default]";

fn aot(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<(), Box<dyn std::error::Error>> {
    use hex_magic::{
        aot::{Options, compile},
        grimoire::Grimoire,
    };
    let input = PathBuf::from(args.next().ok_or(USAGE)?);
    let mut output = None;
    let mut options = Options::default();
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("-o") if output.is_none() => {
                output = Some(PathBuf::from(args.next().ok_or(USAGE)?))
            }
            Some("--max-functions") if options.max_functions.is_none() => {
                options.max_functions =
                    Some(args.next().ok_or(USAGE)?.to_str().ok_or(USAGE)?.parse()?)
            }
            Some("--charm-default") => options.charm_default = true,
            _ => return Err(USAGE.into()),
        }
    }
    let output = output.ok_or(USAGE)?;
    if output.exists() && output.canonicalize()? == input.canonicalize()? {
        return Err("output path matches input".into());
    }
    let data = fs::read(&input)?;
    let start = Instant::now();
    let result = compile(&data, options)?;
    let elapsed = start.elapsed().as_secs_f64();
    let pack = result.pack;
    let n = pack.blocks.len();
    let image = pack.image;
    println!(
        ".pdata functions scanned: {}  basic blocks compiled: {n}",
        result.functions_scanned
    );
    println!(
        "ARM64 code: {} bytes  relocations: {}  internal link sites: {}",
        pack.code.len() * 4,
        pack.relocs.len(),
        pack.links.len()
    );
    println!(
        "Compile: {elapsed:.3} s ({:.0} blocks/s)",
        n as f64 / elapsed.max(1e-9)
    );
    let bytes = pack.to_bytes()?;
    drop(pack);
    fs::write(&output, &bytes)?;
    drop(bytes);
    let size = output.metadata()?.len();
    println!(
        "{}: {size} bytes ({:.3} MiB)",
        output.display(),
        size as f64 / 1048576.
    );
    let start = Instant::now();
    let bytes = fs::read(&output)?;
    let mut loaded = Grimoire::from_bytes(&bytes)?;
    if loaded.image != image || loaded.blocks.len() != n {
        return Err("output does not match compiled image".into());
    }
    let base = 0x7ff7_9c00_0000;
    loaded.rebase(base)?;
    std::hint::black_box(&loaded);
    println!(
        "Read + checksum + load + rebase to {base:#x}: {:.3} ms",
        start.elapsed().as_secs_f64() * 1000.
    );
    Ok(())
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let usage = USAGE;
    let mut args = env::args_os().skip(1);
    match args.next().as_deref().and_then(|arg| arg.to_str()) {
        Some("aot") => return aot(args),
        Some("scan") => {}
        _ => return Err(usage.into()),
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
