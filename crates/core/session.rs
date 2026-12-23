//! An opt-in, process-local snapshot for interactive repository searches.
use std::{
    io::{self, BufRead, Write},
    path::PathBuf,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use anyhow::{Context, ensure};
use ignore::WalkState;
use serde_json::{Value, json};
use termcolor::NoColor;

use crate::flags::{HiArgs, Mode};

/// A compact per-file Bloom filter. Four consecutive bytes determine one
/// bit. Collisions only add candidates; the normal matcher verifies each one.
/// The filter grows with the document to keep saturation roughly constant.
struct Filter {
    bits: Box<[u64]>,
    shift: u32,
}

fn grams(bytes: &[u8]) -> impl Iterator<Item = u32> + '_ {
    bytes.windows(4).map(|word| {
        u32::from_le_bytes(word.try_into().unwrap()).wrapping_mul(0x9E3779B1)
    })
}

impl Filter {
    fn build(bytes: &[u8]) -> Filter {
        // UTF-16 is transcoded during search, so its raw bytes cannot
        // disprove a match. Skip the filter for those documents.
        if bytes.starts_with(&[255, 254]) || bytes.starts_with(&[254, 255]) {
            return Filter { bits: Box::default(), shift: 0 };
        }
        let size = bytes.len().clamp(32, 1 << 24).next_power_of_two() * 2;
        let shift = 32 - size.trailing_zeros();
        let mut bits = vec![0u64; size / 64].into_boxed_slice();
        for hash in grams(bytes) {
            let bit = (hash >> shift) as usize;
            bits[bit / 64] |= 1 << (bit % 64);
        }
        Filter { bits, shift }
    }

    #[inline]
    fn possible(&self, keys: &[u32]) -> bool {
        self.bits.is_empty()
            || keys.iter().all(|&hash| {
                let bit = (hash >> self.shift) as usize;
                self.bits[bit / 64] & (1 << (bit % 64)) != 0
            })
    }
}

struct Document {
    filter: Filter,
    path: PathBuf,
    bytes: Vec<u8>,
}

struct Snapshot {
    docs: Vec<Document>,
    bytes: usize,
}

impl Snapshot {
    fn load(args: &HiArgs) -> anyhow::Result<Snapshot> {
        crate::messages::clear_errors();
        let builder = args.haystack_builder();
        let docs = Mutex::new(Vec::new());
        let failed = Mutex::new(None);
        let bytes = AtomicUsize::new(0);
        args.walk_builder()?.build_parallel().run(|| {
            Box::new(|result| {
                let Some(hay) = builder.build_from_result(result) else {
                    return WalkState::Continue;
                };
                let path = hay.path();
                let read = || -> anyhow::Result<Document> {
                    ensure!(!hay.is_explicit(), "session roots must be directories");
                    use std::io::Read;
                    let file = std::fs::File::open(path).with_context(|| path.display().to_string())?;
                    let len = usize::try_from(file.metadata()?.len())?;
                    ensure!(bytes.fetch_add(len, Ordering::Relaxed)
                        .saturating_add(len) <= 1 << 30,
                        "snapshot exceeds 1 GiB; narrow the roots or use -g or -t");
                    let mut data = Vec::with_capacity(len);
                    file.take(len as u64 + 1).read_to_end(&mut data)?;
                    ensure!(data.len() == len, "file changed during load: {}", path.display());
                    Ok(Document { filter: Filter::build(&data), path: path.to_owned(), bytes: data })
                };
                match read() {
                    Ok(doc) => docs.lock().unwrap().push(doc),
                    Err(err) => {
                        *failed.lock().unwrap() = Some(err);
                        return WalkState::Quit;
                    }
                }
                WalkState::Continue
            })
        });
        if let Some(err) = failed.into_inner().unwrap() {
            return Err(err);
        }
        ensure!(!crate::messages::errored(), "snapshot traversal failed");
        let mut docs = docs.into_inner().unwrap();
        docs.sort_unstable_by(|a, b| {
            a.path.as_os_str().cmp(b.path.as_os_str())
        });
        Ok(Snapshot { docs, bytes: bytes.into_inner() })
    }

    fn ready(&self) -> Value {
        json!({"ready": true, "files": self.docs.len(), "bytes": self.bytes})
    }

    fn query(&self, raw: Vec<String>) -> anyhow::Result<Value> {
        let args = HiArgs::session_query(raw)?;
        let Mode::Search(mode) = args.mode() else { unreachable!() };
        let mut output = Vec::new();
        let matcher = args.matcher()?;
        let keys: Vec<u32> = args
            .session_literal(&matcher)
            .map_or_else(Vec::new, |lit| grams(lit).take(24).collect());
        let finder = args
            .session_literal(&matcher)
            .map(|lit| bstr::Finder::new(lit).into_owned());
        let mut worker = args.search_worker(
            matcher,
            args.searcher()?,
            args.printer(mode, NoColor::new(&mut output)),
        )?;
        let mut matched = false;
        if args.matches_possible() {
            for doc in &self.docs {
                if !doc.filter.possible(&keys)
                    || !args.session_includes(&doc.path)
                {
                    continue;
                }
                if !doc.filter.bits.is_empty()
                    && finder
                        .as_ref()
                        .is_some_and(|f| f.find(&doc.bytes).is_none())
                {
                    continue;
                }
                let result = worker.search_snapshot(&doc.path, &doc.bytes)?;
                matched |= result.has_match();
                if matched && args.quit_after_match() {
                    break;
                }
            }
        }
        drop(worker);
        let code = if matched { 0 } else { 1 };
        match String::from_utf8(output) {
            Ok(text) => Ok(json!({"code": code, "output": text})),
            Err(err) => Ok(json!({"code": code, "bytes": err.into_bytes()})),
        }
    }

    fn request(&mut self, args: &HiArgs, line: &str) -> anyhow::Result<Value> {
        let value = serde_json::from_str::<Value>(line)?;
        let raw = match value {
            Value::String(s) => vec!["-KF".into(), "-e".into(), s],
            other => serde_json::from_value::<Vec<String>>(other)?,
        };
        if raw.is_empty() {
            *self = Snapshot::load(args)?;
            return Ok(self.ready());
        }
        self.query(raw)
    }
}

pub(crate) fn run(args: &HiArgs) -> anyhow::Result<()> {
    let mut snapshot = Snapshot::load(args)?;
    let mut out = io::BufWriter::new(io::stdout().lock());
    writeln!(out, "{}", snapshot.ready())?;
    out.flush()?;
    for line in io::stdin().lock().lines() {
        let reply = snapshot.request(args, &line?).unwrap_or_else(
            |err| json!({"code": 2, "error": format!("{err:#}")}),
        );
        serde_json::to_writer(&mut out, &reply)?;
        writeln!(out)?;
        out.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_preserves_every_substring() {
        for len in [0, 1, 3, 4, 31, 32, 33, 64, 500, 8193] {
            let data: Vec<u8> = (0..len).map(|i| (i * 97) as u8).collect();
            let filter = Filter::build(&data);
            for slice in data.windows(17.min(len.max(1))) {
                assert!(filter.possible(&grams(slice).collect::<Vec<_>>()));
            }
        }
    }

    #[test]
    fn session_verifies_patterns_and_fallbacks() {
        let docs = [
            ("one.rs", &b"first\nneedle\nlast\n"[..]),
            ("two.txt", &b"other\n"[..]),
            ("utf16.txt", &b"\xff\xfen\0e\0e\0d\0l\0e\0\n\0"[..]),
        ]
        .into_iter()
        .map(|(path, data)| Document {
            path: path.into(),
            bytes: data.to_vec(),
            filter: Filter::build(data),
        })
        .collect();
        let s = Snapshot { docs, bytes: 0 };
        let run =
            |v: &[&str]| s.query(v.iter().map(|a| a.to_string()).collect());
        assert_eq!(
            run(&["-l", "needle"]).unwrap()["output"],
            "one.rs\nutf16.txt\n"
        );
        assert_eq!(
            run(&["-n", "-t", "rust", r"\bneedle\b"]).unwrap()["output"],
            "one.rs:2:needle\n"
        );
        assert_eq!(
            run(&["--files-without-match", "needle"]).unwrap()["output"],
            "two.txt\n"
        );
        assert_eq!(
            run(&["-l", "needle|other"]).unwrap()["output"],
            "one.rs\ntwo.txt\nutf16.txt\n"
        );
        assert_eq!(run(&["-l", "missing"]).unwrap()["code"], 1);
        assert!(run(&["--pre", "echo", "needle"]).is_err());
        assert!(run(&["-f", "-"]).is_err());
        assert!(run(&["["]).is_err());
    }
}
