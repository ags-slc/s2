pub mod check;
pub mod decrypt;
pub mod edit;
pub mod encrypt;
pub mod exec;
pub mod health;
pub mod hook;
pub mod init;
pub mod list;
pub mod migrate;
pub mod redact;
pub mod scan;
pub mod set;
pub mod unset;

/// Frame validated rows consistently, including empty arrays and empty JSONL streams.
fn write_json<T: serde::Serialize>(
    rows: impl IntoIterator<Item = T>,
    array: bool,
) -> Result<(), crate::error::S2Error> {
    use serde::Serializer;
    use std::io::{self, Write};

    let mut out = io::stdout().lock();
    if array {
        serde_json::Serializer::new(&mut out)
            .collect_seq(rows)
            .map_err(io::Error::other)?;
        writeln!(out)?;
    } else {
        for row in rows {
            serde_json::to_writer(&mut out, &row).map_err(io::Error::other)?;
            writeln!(out)?;
        }
    }
    Ok(())
}
