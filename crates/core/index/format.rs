//! The on-disk index is an immutable, checksummed file. Each bucket groups
//! documents with similar sizes. Its Bloom filters are transposed so a
//! query reads one short row per four-byte key, not one page per document.
use std::{
    collections::BTreeSet,
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, ensure};

use super::journal::{Journal, Stamp};

const MAGIC: &[u8; 8] = b"RGIDX003";
const MIN_LOG: u32 = 6;
const MAX_LOG: u32 = 18;
const LOGS: std::ops::RangeInclusive<u32> = MIN_LOG..=MAX_LOG;
pub(crate) const DIR: u8 = 1;
pub(crate) const IGNORED: u8 = 2;
pub(crate) const HIDDEN: u8 = 3;
const PAGE: usize = 4096;
pub(super) const MAX_BYTES: usize = 256 << 20;
pub(super) const MAX_FILES: usize = 1_000_000;

pub(super) fn keys(bytes: &[u8]) -> impl Iterator<Item = u32> + '_ {
    bytes.windows(4).map(|chunk| {
        // ASCII case folding can only create false positives. Use the high
        // bits of the product, so every input byte affects small filters.
        let word = u32::from_le_bytes(chunk.try_into().unwrap()) | 0x20202020;
        word.wrapping_mul(0x9e3779b1)
    })
}

pub(super) struct Entry {
    pub id: u64,
    pub name: String,
    bits: Box<[u64]>,
}

impl Entry {
    pub fn new(id: u64, name: String, bytes: &[u8]) -> Entry {
        let size =
            bytes.len().clamp(1 << MIN_LOG, 1 << MAX_LOG).next_power_of_two();
        let shift = 32 - size.trailing_zeros();
        let mut bits = vec![0u64; size / 64].into_boxed_slice();
        for hash in keys(bytes) {
            let bit = (hash >> shift) as usize;
            bits[bit / 64] |= 1 << (bit % 64);
        }
        Entry { id, name, bits }
    }

    pub fn unfiltered(id: u64, name: String) -> Entry {
        Entry { id, name, bits: Box::new([u64::MAX]) }
    }

    pub fn cost(&self) -> usize {
        self.name.len() + 16 + self.bits.len() * 8
    }
}

pub(super) fn encode(
    key: u64,
    stamp: Stamp,
    mut watched: Vec<u64>,
    mut files: Vec<Entry>,
    skipped: Vec<(String, u8)>,
) -> Result<Vec<u8>> {
    watched.sort_unstable();
    watched.dedup();
    files.sort_unstable_by_key(|f| f.bits.len());
    let mut ids: Vec<_> =
        files.iter().enumerate().map(|(i, f)| (f.id, i as u32)).collect();
    ids.sort_unstable();
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&key.to_le_bytes());
    out.extend_from_slice(&stamp.root.to_le_bytes());
    out.extend_from_slice(&stamp.serial.to_le_bytes());
    out.extend_from_slice(&stamp.journal.to_le_bytes());
    out.extend_from_slice(&stamp.next.to_le_bytes());
    out.extend_from_slice(&(watched.len() as u32).to_le_bytes());
    out.extend_from_slice(&(files.len() as u32).to_le_bytes());
    for id in watched {
        out.extend_from_slice(&id.to_le_bytes());
    }
    for (id, i) in ids {
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&i.to_le_bytes());
    }
    let mut offset = 0u32;
    out.extend_from_slice(&offset.to_le_bytes());
    for entry in &files {
        offset = offset
            .checked_add(entry.name.len() as u32)
            .context("long paths")?;
        out.extend_from_slice(&offset.to_le_bytes());
    }
    for entry in &files {
        out.extend_from_slice(entry.name.as_bytes());
    }
    // A query can re-include an otherwise ignored file via -g or -t.
    // Record just its relative name and reason. Never read ignored content.
    let size_at = out.len();
    out.extend_from_slice(&0u32.to_le_bytes());
    for (name, kind) in skipped {
        out.push(kind);
        out.extend_from_slice(&(name.len() as u32).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
    }
    let skipped_len = (out.len() - size_at - 4) as u32;
    out[size_at..size_at + 4].copy_from_slice(&skipped_len.to_le_bytes());
    let mut remaining = &files[..];
    for log in LOGS {
        let rows = 1usize << log;
        let len = remaining.partition_point(|f| f.bits.len() == rows / 64);
        out.extend_from_slice(&(len as u32).to_le_bytes());
        let stride = len.div_ceil(8);
        let start = out.len();
        ensure!(start + rows * stride < MAX_BYTES, "index too large");
        out.resize(start + rows * stride, 0);
        let table = &mut out[start..];
        for (i, entry) in remaining[..len].iter().enumerate() {
            for (word, &value) in entry.bits.iter().enumerate() {
                let mut bits = value;
                while bits != 0 {
                    let row = word * 64 + bits.trailing_zeros() as usize;
                    table[row * stride + i / 8] |= 1 << (i % 8);
                    bits &= bits - 1;
                }
            }
        }
        remaining = &remaining[len..];
    }
    ensure!(remaining.is_empty(), "unknown bucket");
    let size = out.len();
    for start in (0..size).step_by(PAGE) {
        let crc = crc32fast::hash(&out[start..(start + PAGE).min(size)]);
        out.extend_from_slice(&crc.to_le_bytes());
    }
    out.extend_from_slice(&(size as u32).to_le_bytes());
    ensure!(out.len() <= MAX_BYTES, "index too large");
    Ok(out)
}

/// Check pages before using them. The checksum table allows sparse access
/// without forcing the entire mapping into each process's working set.
struct Pages<'a> {
    data: &'a [u8],
    sums: &'a [u8],
    checked: Vec<bool>,
}

impl<'a> Pages<'a> {
    fn new(bytes: &'a [u8]) -> Result<Pages<'a>> {
        ensure!(
            (4..=MAX_BYTES).contains(&bytes.len()),
            "invalid index length"
        );
        let (body, footer) = bytes.split_at(bytes.len() - 4);
        let size = u32::from_le_bytes(footer.try_into().unwrap()) as usize;
        let pages = size.div_ceil(PAGE);
        ensure!(
            size <= MAX_BYTES && size + 4 * pages == body.len(),
            "invalid index footer"
        );
        let (data, sums) = body.split_at(size);
        Ok(Pages { data, sums, checked: vec![false; pages] })
    }

    fn get(&mut self, offset: usize, n: usize) -> Result<&'a [u8]> {
        let end = offset.checked_add(n).context("index offset overflow")?;
        let range = self.data.get(offset..end).context("short index")?;
        for p in offset / PAGE..end.div_ceil(PAGE) {
            if self.checked[p] {
                continue;
            }
            let bytes =
                &self.data[p * PAGE..((p + 1) * PAGE).min(self.data.len())];
            ensure!(
                crc32fast::hash(bytes).to_le_bytes()
                    == self.sums[p * 4..p * 4 + 4],
                "damaged index page"
            );
            self.checked[p] = true;
        }
        Ok(range)
    }

    fn u32(&mut self, i: usize) -> Result<usize> {
        Ok(u32::from_le_bytes(self.get(i, 4)?.try_into().unwrap()) as usize)
    }

    fn u64(&mut self, i: usize) -> Result<u64> {
        Ok(u64::from_le_bytes(self.get(i, 8)?.try_into().unwrap()))
    }

    fn contains(&mut self, base: usize, len: usize, id: u64) -> Result<bool> {
        let i = self.find(base, 8, len, id)?;
        Ok(i < len && self.u64(base + i * 8)? == id)
    }

    fn find(
        &mut self,
        base: usize,
        stride: usize,
        len: usize,
        id: u64,
    ) -> Result<usize> {
        let (mut lo, mut hi) = (0, len);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.u64(base + mid * stride)? < id {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(lo)
    }
}

pub(super) fn lookup(
    bytes: &[u8],
    key: u64,
    journal: &Journal,
    needles: &[Vec<u32>],
    prefix: &Path,
    args: &crate::flags::HiArgs,
) -> Result<Option<Vec<PathBuf>>> {
    let mut pages = Pages::new(bytes)?;
    ensure!(
        pages.get(0, 8)? == MAGIC && pages.u64(8)? == key,
        "different index version or scope"
    );
    let stamp = Stamp {
        root: pages.u64(16)?,
        serial: pages.u32(24)? as u32,
        journal: pages.u64(28)?,
        next: pages.u64(36)? as i64,
    };
    let nwatched = pages.u32(44)?;
    let count = pages.u32(48)?;
    ensure!(nwatched <= MAX_FILES && count <= MAX_FILES, "invalid file count");
    let watched = 52;
    let ids = watched + 8 * nwatched;
    let offsets = ids + 12 * count;
    let paths = offsets + 4 * (count + 1);
    let path_bytes = pages.u32(offsets + count * 4)?;
    ensure!(path_bytes <= MAX_BYTES, "invalid path section");
    let mut pos = paths + path_bytes;
    let mut selected = BTreeSet::new();
    // Replayed content edits bypass the old filter, including every hard
    // link to the changed file. A change in membership triggers a new walk.
    journal.replay(stamp, |change| {
        ensure!(
            !pages.contains(watched, nwatched, change.id)?,
            "directory or ignore file changed"
        );
        let mut i = pages.find(ids, 12, count, change.id)?;
        if i < count && pages.u64(ids + i * 12)? == change.id {
            ensure!(change.content_only(), "file membership changed");
            while i < count && pages.u64(ids + i * 12)? == change.id {
                selected.insert(pages.u32(ids + i * 12 + 8)?);
                i += 1;
            }
            ensure!(selected.len() <= 128, "many file edits");
        } else {
            ensure!(
                !pages.contains(watched, nwatched, change.parent)?,
                "directory membership changed"
            );
        }
        Ok(())
    })?;
    let edited = selected.len();
    let skipped = pages.u32(pos)?;
    pos += 4;
    ensure!(
        skipped <= pages.data.len().saturating_sub(pos),
        "bad exclusion section"
    );
    let mut result = Vec::new();
    if args.index_filtered() {
        let end = pos + skipped;
        let mut at = pos;
        while at < end {
            let kind = pages.get(at, 1)?[0];
            let len = pages.u32(at + 1)?;
            at += 5;
            ensure!(
                matches!(kind, DIR | HIDDEN | IGNORED)
                    && len > 0
                    && len <= end.saturating_sub(at),
                "bad exclusion"
            );
            let path = relative(pages.get(at, len)?)?;
            let path = prefix.join(path);
            match args.index_accepts(&path, kind) {
                None => return Ok(None),
                Some(true) => result.push(path),
                Some(false) => {}
            }
            at += len;
        }
    }
    pos += skipped;
    let mut base = 0;
    for log in LOGS {
        let n = pages.u32(pos)?;
        pos += 4;
        ensure!(n <= count - base, "invalid bucket");
        if n == 0 {
            continue;
        }
        let stride = n.div_ceil(8);
        let mut mask = vec![0u8; stride];
        for keys in needles {
            let mut candidate = vec![0xff; stride];
            for &hash in keys {
                let row = (hash >> (32 - log)) as usize;
                let bits = pages.get(pos + row * stride, stride)?;
                for (dst, src) in candidate.iter_mut().zip(bits) {
                    *dst &= *src;
                }
            }
            for (dst, src) in mask.iter_mut().zip(candidate) {
                *dst |= src;
            }
        }
        for (i, mut byte) in mask.into_iter().enumerate() {
            while byte != 0 {
                let j = i * 8 + byte.trailing_zeros() as usize;
                if j < n {
                    selected.insert(base + j);
                }
                byte &= byte - 1;
            }
        }
        base += n;
        pos += stride * (1usize << log);
        ensure!(pos <= pages.data.len(), "truncated bucket");
    }
    ensure!(pos == pages.data.len() && base == count, "invalid index layout");
    result.reserve(selected.len());
    for i in selected {
        ensure!(i < count, "invalid document");
        let start = pages.u32(offsets + i * 4)?;
        let end = pages.u32(offsets + (i + 1) * 4)?;
        ensure!(start < end && end <= path_bytes, "invalid path offset");
        let path =
            prefix.join(relative(pages.get(paths + start, end - start)?)?);
        if !args.index_filtered() || args.index_accepts(&path, 0) == Some(true)
        {
            result.push(path);
        }
    }
    log::debug!(
        "index hit: {} of {count} candidate files, {edited} edited",
        result.len()
    );
    // With no candidates we cannot distinguish a negative match from a
    // filter that excluded every file, for which rg may print a warning.
    if result.is_empty() && args.has_implicit_path() && args.index_filtered() {
        return Ok(None);
    }
    Ok(Some(result))
}

fn relative(bytes: &[u8]) -> Result<&Path> {
    let path = Path::new(std::str::from_utf8(bytes)?);
    ensure!(
        path.components().all(|c| matches!(c, Component::Normal(_))),
        "invalid relative path"
    );
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_damaged_pages_and_unsafe_paths() {
        let stamp = Stamp { root: 1, serial: 2, journal: 3, next: 4 };
        let mut data = encode(
            42,
            stamp,
            vec![1],
            vec![Entry::new(5, "src/file".into(), b"needle")],
            vec![],
        )
        .unwrap();
        assert_eq!(Pages::new(&data).unwrap().u64(8).unwrap(), 42);
        data[11] ^= 1;
        assert!(Pages::new(&data).unwrap().u64(8).is_err());
        assert!(Pages::new(&data[..data.len() - 1]).is_err());
        assert!(relative(b"../escape").is_err());
        assert!(relative(b"C:/escape").is_err());
    }

    #[test]
    fn ascii_filter_retains_every_substring() {
        for len in [4, 31, 64, 65, 512, 1025, 8192, 270000] {
            let text = b"aQ38_bB:s!".repeat(len / 10 + 1);
            let file = Entry::new(7, "file".into(), &text[..len]);
            let shift = 32 - (file.bits.len() * 64).trailing_zeros();
            for hash in keys(&text[..len].to_ascii_uppercase()) {
                let i = (hash >> shift) as usize;
                assert_ne!(file.bits[i / 64] & (1 << (i % 64)), 0);
            }
        }
    }
}
