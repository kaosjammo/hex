use crate::Counts;
use object::read::pe::{Import, PeFile64};
use object::{LittleEndian as LE, Object, ObjectSection, pe};
use std::{collections::BTreeMap, io, ops::Range};

/// Image-relative addresses. The upper bound is exclusive, and the unwind
/// field retains the raw value (including any low-bit indirection flag).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeFunction {
    pub begin_address: u32,
    pub end_address: u32,
    pub unwind_info_address: u32,
}

#[derive(Debug)]
pub struct Profile {
    pub file_size: usize,
    pub image_base: u64,
    pub image_size: u32,
    pub entry_rva: u32,
    pub subsystem: u16,
    pub sections: u16,
    pub timestamp: u32,
    pub text_range: Range<u32>,
    pub covered_bytes: u32,
    pub functions: Vec<RuntimeFunction>,
    /// Import address table slots by DLL. Ordinals are written as #N.
    pub imports: BTreeMap<String, Vec<String>>,
    pub pdata: Counts,
    pub text: Counts,
}

fn invalid(message: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

/// Read the AMD64 exception directory independently of instruction profiling.
/// Its size, rather than the section's raw size, excludes alignment padding.
pub fn runtime_functions(file: &PeFile64<'_>) -> io::Result<Vec<RuntimeFunction>> {
    let functions = exception_records(file)?;
    for f in &functions {
        if f.begin_address >= f.end_address {
            return Err(invalid(format!(
                "invalid function range at RVA {:#x}",
                f.begin_address
            )));
        }
    }
    Ok(functions)
}

// AOT may skip an unusable range without losing later records.
pub(crate) fn exception_records(file: &PeFile64<'_>) -> io::Result<Vec<RuntimeFunction>> {
    if file.nt_headers().file_header.machine.get(LE) != pe::IMAGE_FILE_MACHINE_AMD64 {
        return Err(invalid("expected an AMD64 PE32+ image"));
    }
    let Some(dir) = file.data_directory(pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION) else {
        return Ok(Vec::new());
    };
    let bytes = dir
        .data(file.data(), &file.section_table())
        .map_err(invalid)?;
    let (entries, rest) = object::pod::slice_from_bytes::<pe::ImageRuntimeFunctionEntry>(
        bytes,
        bytes.len() / size_of::<pe::ImageRuntimeFunctionEntry>(),
    )
    .map_err(|_| invalid("misaligned exception directory"))?;
    if !rest.is_empty() {
        return Err(invalid("partial RUNTIME_FUNCTION in exception directory"));
    }
    let mut functions = Vec::with_capacity(entries.len());
    for entry in entries {
        let f = RuntimeFunction {
            begin_address: entry.begin_address.get(LE),
            end_address: entry.end_address.get(LE),
            unwind_info_address: entry.unwind_info_address_or_data.get(LE),
        };
        functions.push(f);
    }
    Ok(functions)
}

fn imports(file: &PeFile64<'_>) -> object::read::Result<BTreeMap<String, Vec<String>>> {
    let mut dlls = BTreeMap::<String, Vec<String>>::new();
    if let Some(table) = file.import_table()? {
        for descriptor in table.descriptors()? {
            let d = descriptor?;
            let name = String::from_utf8_lossy(table.name(d.name.get(LE))?).into_owned();
            let symbols = dlls.entry(name).or_default();
            let lookup = d.original_first_thunk.get(LE);
            let mut thunks = table.thunks(if lookup == 0 {
                d.first_thunk.get(LE)
            } else {
                lookup
            })?;
            while let Some(thunk) = thunks.next::<pe::ImageNtHeaders64>()? {
                symbols.push(match table.import::<pe::ImageNtHeaders64>(thunk)? {
                    Import::Name(_, name) => String::from_utf8_lossy(name).into_owned(),
                    Import::Ordinal(n) => format!("#{n}"),
                });
            }
        }
    }
    Ok(dlls)
}

/// Count the union intersected with file-backed .text. Keep the original
/// exception table order available to the AOT caller.
fn coverage(functions: &[RuntimeFunction], text: Range<u32>) -> u32 {
    let mut ranges: Vec<_> = functions
        .iter()
        .map(|f| (f.begin_address, f.end_address))
        .collect();
    ranges.sort_unstable();
    let mut cursor = text.start;
    let mut bytes = 0;
    for (start, end) in ranges {
        bytes += end.min(text.end).saturating_sub(start.max(cursor));
        cursor = cursor.max(end);
    }
    bytes
}

/// Decode each exception record from its own start, even outside .text.
/// The separate linear sweep includes leaf routines and alignment bytes.
pub fn scan(data: &[u8]) -> io::Result<Profile> {
    let file = PeFile64::parse(data).map_err(invalid)?;
    let functions = runtime_functions(&file)?;
    let section = file
        .section_by_name(".text")
        .ok_or_else(|| invalid("missing .text"))?;
    let start = section.pe_section().virtual_address.get(LE);
    let bytes = section.data().map_err(invalid)?;
    let end = start
        .checked_add(bytes.len() as u32)
        .ok_or_else(|| invalid(".text RVA overflow"))?;
    let text_range = start..end;
    let mut text = Counts::default();
    text.decode(start, bytes);
    let mut pdata = Counts::default();
    for f in &functions {
        let code = file
            .section_table()
            .pe_data_at(data, f.begin_address)
            .and_then(|tail| tail.get(..(f.end_address - f.begin_address) as usize))
            .ok_or_else(|| {
                invalid(format!(
                    "function outside file-backed section at RVA {:#x}",
                    f.begin_address
                ))
            })?;
        pdata.decode(f.begin_address, code);
    }
    let nt = file.nt_headers();
    Ok(Profile {
        file_size: data.len(),
        image_base: nt.optional_header.image_base.get(LE),
        image_size: nt.optional_header.size_of_image.get(LE),
        entry_rva: nt.optional_header.address_of_entry_point.get(LE),
        subsystem: nt.optional_header.subsystem.get(LE),
        sections: nt.file_header.number_of_sections.get(LE),
        timestamp: nt.file_header.time_date_stamp.get(LE),
        covered_bytes: coverage(&functions, text_range.clone()),
        text_range,
        functions,
        imports: imports(&file).map_err(invalid)?,
        pdata,
        text,
    })
}
