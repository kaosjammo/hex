//! Compare identical guest spans at every supported OpenTTD .pdata entry.
//! No runtime selection bias, trace fusion, relocation padding or slab slack.
use hex_charm::{CharmConfig, compile_block, v2};
use object::{Object, ObjectSection, read::pe::PeFile64};
use std::io::{BufWriter, Write};

fn main() {
    let bytes = std::fs::read(std::env::args_os().nth(1).expect("PE path")).unwrap();
    let pe = PeFile64::parse(bytes.as_slice()).unwrap();
    let section = pe.section_by_name(".text").unwrap();
    let text = section.data().unwrap();
    let mut dump =
        std::env::var_os("V2_DUMP_CODE").map(|p| BufWriter::new(std::fs::File::create(p).unwrap()));
    let functions = hex_magic::runtime_functions(&pe).unwrap();
    let mut totals = [0usize; 5];
    let mut guest = 0;
    let mut blocks = 0;
    for f in &functions {
        let ip = pe.relative_address_base() + f.begin_address as u64;
        let Some(offset) = ip.checked_sub(section.address()) else {
            continue;
        };
        let len = (f.end_address - f.begin_address) as usize;
        let Some(rest) = text.get(offset as usize..offset as usize + len) else {
            continue;
        };
        let spell = hex_spell::compile_block(ip, rest);
        if spell.unimplemented_rip.is_some() {
            continue;
        }
        let window = &rest[..spell.guest_len];
        let cfg = CharmConfig {
            trace_fusion: false,
            max_trace_insns: 512,
            ..Default::default()
        };
        let charm = compile_block(ip, window, cfg);
        if charm.guest_len != window.len() {
            continue;
        }
        let persist = v2::compile_block(
            ip,
            window,
            CharmConfig {
                dead_flags: false,
                ..cfg
            },
            false,
        );
        let ibc = v2::compile_block(
            ip,
            window,
            CharmConfig {
                dead_flags: false,
                ..cfg
            },
            true,
        );
        let flags = v2::compile_block(ip, window, cfg, true);
        for b in [&persist, &ibc, &flags] {
            assert_eq!(b.guest_ranges, [(ip, window.len())]);
            assert_eq!(b.unimplemented_rip, None);
            if let Some(file) = dump.as_mut() {
                for w in &b.code {
                    file.write_all(&w.to_le_bytes()).unwrap()
                }
            }
        }
        // Include the dedicated revocation NOP on each IBC-enabled entry.
        let words = [
            spell.code.len(),
            charm.code.len() + 1,
            persist.code.len(),
            ibc.code.len() + 1,
            flags.code.len() + 1,
        ];
        for (n, w) in totals.iter_mut().zip(words) {
            *n += w * 4
        }
        guest += window.len();
        blocks += 1;
    }
    println!(
        "{blocks}/{} functions, {guest} guest bytes",
        functions.len()
    );
    for (label, n) in ["SPELL", "CHARM", "persist", "ibc", "deadflags"]
        .into_iter()
        .zip(totals)
    {
        println!("{label}: {n} host bytes, {:.6}x", n as f64 / guest as f64)
    }
}
