use crate::{Category, Counts, Profile};
use std::io::{self, Write};

const TARGETS: [u64; 7] = [500, 800, 900, 950, 990, 999, 1000];

fn percent(n: u64, total: u64) -> f64 {
    100.0 * n as f64 / total.max(1) as f64
}

impl Counts {
    // Integer comparisons keep the 99.9% and 100% cut-offs exact.
    fn thresholds(&self) -> [usize; TARGETS.len()] {
        let ranked = self.ranked_mnemonics();
        TARGETS.map(|target| {
            let mut sum = 0;
            for (index, &(_, n)) in ranked.iter().enumerate() {
                sum += n;
                if sum * 1000 >= target * self.instructions {
                    return index + 1;
                }
            }
            0
        })
    }
}

impl Profile {
    pub fn summary(&self, mut out: impl Write) -> io::Result<()> {
        writeln!(
            out,
            "AMD64 PE32+  base {:#x}  entry RVA {:#x}  image {} bytes  file {} bytes",
            self.image_base, self.entry_rva, self.image_size, self.file_size
        )?;
        writeln!(
            out,
            "{} .pdata records cover {} of {} .text bytes ({:.4}%)",
            self.functions.len(),
            self.covered_bytes,
            self.text_range.len(),
            percent(self.covered_bytes.into(), self.text_range.len() as u64)
        )?;
        writeln!(
            out,
            "{} DLLs, {} imports",
            self.imports.len(),
            self.imports.values().map(Vec::len).sum::<usize>()
        )?;
        for (dll, symbols) in &self.imports {
            writeln!(out, "  {dll} ({})", symbols.len())?;
        }
        for (label, c) in [(".pdata", &self.pdata), (".text", &self.text)] {
            writeln!(
                out,
                "{label}  {} instructions, {} mnemonics, {} forms, {} invalid bytes in {} ranges",
                c.instructions,
                c.mnemonics.len(),
                c.forms.len(),
                c.invalid_bytes(),
                c.invalid.len()
            )?;
            writeln!(
                out,
                "  Mnemonics for 50/80/90/95/99/99.9/100%  {:?}",
                c.thresholds()
            )?;
        }
        writeln!(out, "{:20} {:>10} {:>10}", "Category", ".pdata", ".text")?;
        for &(category, label) in Category::LABELS {
            let [a, b] = [&self.pdata, &self.text]
                .map(|c| c.categories.get(&category).copied().unwrap_or(0));
            writeln!(out, "{label:20} {a:10} {b:10}")?;
        }
        Ok(())
    }

    pub fn markdown(&self, name: &str, mut out: impl Write) -> io::Result<()> {
        let scans = [&self.pdata, &self.text];
        let subsystem = match self.subsystem {
            2 => "Windows GUI",
            3 => "Windows console",
            _ => "Other",
        };
        writeln!(out, "## `{name}`\n")?;
        writeln!(
            out,
            "AMD64 PE32+ · {subsystem} ({}) · {} sections · {} file bytes · {} image bytes<br>",
            self.subsystem, self.sections, self.file_size, self.image_size
        )?;
        writeln!(
            out,
            "Image base `{:#x}` · entry RVA `{:#x}` · COFF timestamp `{:#010x}`<br>",
            self.image_base, self.entry_rva, self.timestamp
        )?;
        writeln!(
            out,
            "**{} runtime functions** cover {} of {} file-backed `.text` bytes ({:.4}%). The section spans RVAs `{:#x}..{:#x}`.\n",
            self.functions.len(),
            self.covered_bytes,
            self.text_range.len(),
            percent(self.covered_bytes.into(), self.text_range.len() as u64),
            self.text_range.start,
            self.text_range.end
        )?;
        writeln!(
            out,
            "Each `.pdata` range starts a fresh decoder. The independent `.text` sweep includes leaf routines, padding and data. Both count valid static decodes, including possible data misread as code. Neither measures execution.\n"
        )?;
        writeln!(
            out,
            "| Scan | Instructions | Mnemonics | Forms | Invalid ranges | Invalid bytes |\n|---|---:|---:|---:|---:|---:|"
        )?;
        for (label, c) in [(".pdata", &self.pdata), (".text", &self.text)] {
            writeln!(
                out,
                "| `{label}` | {} | {} | {} | {} | {} |",
                c.instructions,
                c.mnemonics.len(),
                c.forms.len(),
                c.invalid.len(),
                c.invalid_bytes()
            )?;
        }

        writeln!(
            out,
            "\n### Cumulative mnemonic coverage\n\n| Target | .pdata mnemonics | .text mnemonics |\n|---:|---:|---:|"
        )?;
        let [a, b] = scans.map(Counts::thresholds);
        for (index, target) in TARGETS.iter().enumerate() {
            writeln!(
                out,
                "| {}% | {} | {} |",
                *target as f64 / 10.,
                a[index],
                b[index]
            )?;
        }
        writeln!(
            out,
            "\n### Instruction families\n\nEach instruction counts once. LOCK and memory XCHG take priority, then string operations (including REP), then system instructions and traps (including INT3). Remaining forms use iced-x86 encoding and CPUID metadata. x87 includes FISTTP.\n"
        )?;
        writeln!(
            out,
            "| Category | .pdata | Share | .text | Share |\n|---|---:|---:|---:|---:|"
        )?;
        for &(category, label) in Category::LABELS {
            write!(out, "| {label} |")?;
            for c in scans {
                let n = c.categories.get(&category).copied().unwrap_or(0);
                write!(out, " {n} | {:.5}% |", percent(n, c.instructions))?;
            }
            writeln!(out)?;
        }

        writeln!(
            out,
            "\n### Import table\n\n{} DLLs and {} slots. `#N` denotes an ordinal. Counts include continuation rows.\n",
            self.imports.len(),
            self.imports.values().map(Vec::len).sum::<usize>()
        )?;
        writeln!(
            out,
            "| DLL | Slots | Imports in table order |\n|---|---:|---|"
        )?;
        for (dll, symbols) in &self.imports {
            write!(out, "| `{dll}` | {} |", symbols.len())?;
            for (index, symbol) in symbols.iter().enumerate() {
                if index != 0 && index % 8 == 0 {
                    write!(out, " |\n| | |")?;
                }
                write!(out, " `{symbol}`")?;
            }
            writeln!(out, " |")?;
        }

        writeln!(
            out,
            "\n### Ranked mnemonic burn-down\n\nEach scan ranks independently by frequency, breaking ties by iced-x86 enum value. Percentages are cumulative.\n"
        )?;
        writeln!(
            out,
            "| Rank | .pdata mnemonic | Count | Covered | .text mnemonic | Count | Covered |\n|---:|---|---:|---:|---|---:|---:|"
        )?;
        let ranked = scans.map(Counts::ranked_mnemonics);
        let mut sums = [0u64; 2];
        for index in 0..ranked[0].len().max(ranked[1].len()) {
            write!(out, "| {} |", index + 1)?;
            for (side, list) in ranked.iter().enumerate() {
                if let Some(&(m, n)) = list.get(index) {
                    sums[side] += n;
                    write!(
                        out,
                        " `{m:?}` | {n} | {:.6}% |",
                        percent(sums[side], scans[side].instructions)
                    )?;
                } else {
                    write!(out, " | | |")?;
                }
            }
            writeln!(out)?;
        }

        writeln!(
            out,
            "\n### Top 80 instruction forms\n\n| Rank | .pdata form | Count | .text form | Count |\n|---:|---|---:|---|---:|"
        )?;
        let forms = scans.map(Counts::ranked_forms);
        for index in 0..80.min(forms[0].len().max(forms[1].len())) {
            write!(out, "| {} |", index + 1)?;
            for list in &forms {
                if let Some((code, n)) = list.get(index) {
                    write!(out, " `{code:?}` | {n} |")?;
                } else {
                    write!(out, " | |")?;
                }
            }
            writeln!(out)?;
        }
        for (label, c) in [(".pdata", &self.pdata), (".text", &self.text)] {
            if c.invalid.is_empty() {
                continue;
            }
            writeln!(
                out,
                "\n<details><summary>{label} invalid ranges (hexadecimal RVAs, end exclusive)</summary>\n\n```text"
            )?;
            for row in c.invalid.chunks(4) {
                for (index, r) in row.iter().enumerate() {
                    if index != 0 {
                        write!(out, "  ")?;
                    }
                    write!(out, "{:08x}..{:08x}", r.start, r.end)?;
                }
                writeln!(out)?;
            }
            writeln!(out, "```\n\n</details>")?;
        }
        Ok(())
    }
}

#[test]
fn cutoffs_use_exact_counts() {
    let mut c = Counts::default();
    c.decode(0, &[0x90; 999]);
    c.decode(999, &[0xc3]);
    assert_eq!(c.thresholds(), [1, 1, 1, 1, 1, 1, 2]);
    c.decode(1000, &[0xc3]);
    assert_eq!(c.thresholds(), [1, 1, 1, 1, 1, 2, 2]);
}
