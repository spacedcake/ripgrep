/// Count both occurrences and matching lines for a byte range in a single pass.
/// Unsupported CPUs use the ordinary matcher.
pub(super) fn range(
    buf: &[u8],
    lo: u8,
    hi: u8,
    term: u8,
    ascii_only: bool,
) -> Option<(u64, u64)> {
    #[cfg(target_arch = "x86_64")]
    if is_x86_feature_detected!("avx2") && is_x86_feature_detected!("popcnt") {
        // SAFETY: Both required CPU features were detected above.
        return unsafe { range_avx2(buf, lo, hi, term, ascii_only) };
    }
    let _ = (buf, lo, hi, term, ascii_only);
    None
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,popcnt")]
unsafe fn range_avx2(
    buf: &[u8],
    lo: u8,
    hi: u8,
    term: u8,
    ascii_only: bool,
) -> Option<(u64, u64)> {
    use std::arch::x86_64::*;

    let low = _mm256_set1_epi8(lo as i8);
    let high = _mm256_set1_epi8(hi as i8);
    let newline = _mm256_set1_epi8(term as i8);
    let (mut lines, mut hits, mut carry) = (0u64, 0u64, 0u64);
    // Accumulate high bits while counting to avoid a second ASCII scan.
    let mut seen = _mm256_setzero_si256();
    let (chunks, tail) = buf.as_chunks::<32>();
    for chunk in chunks {
        // SAFETY: Each chunk contains exactly 32 initialized bytes.
        let v = unsafe { _mm256_loadu_si256(chunk.as_ptr().cast()) };
        seen = _mm256_or_si256(seen, v);
        let ends = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, newline)) as u32;
        let clamped = _mm256_min_epu8(high, _mm256_max_epu8(low, v));
        let mask =
            _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, clamped)) as u32 & !ends;
        // Each match starts a carry through a run of non-terminators.
        // Multiple hits coalesce. A terminator absorbs the carry and
        // leaves one set bit for the entire matching line.
        let sum = u64::from(!ends) + u64::from(mask) + carry;
        lines += u64::from((sum as u32 & ends).count_ones());
        hits += u64::from(mask.count_ones());
        carry = sum >> 32;
    }
    if ascii_only && (_mm256_movemask_epi8(seen) != 0 || !tail.is_ascii()) {
        return None;
    }
    for &b in tail {
        if b != term && (lo..=hi).contains(&b) {
            hits += 1;
            carry = 1;
        } else if b == term {
            lines += carry;
            carry = 0;
        }
    }
    Some((lines + carry, hits))
}

#[cfg(test)]
mod tests {
    use super::range;

    #[test]
    fn ascii_range() {
        let mut buf = [b'5'; 97];
        buf[31] = b'\n';
        buf[32] = b'\n';
        buf[65] = b'\n';
        if let Some(counts) = range(&buf, b'0', b'9', b'\n', true) {
            assert_eq!(counts, (3, 94));
            for i in [0, 32, 95, 96] {
                buf[i] = 0x80;
                assert!(range(&buf, b'0', b'9', b'\n', true).is_none());
                buf[i] = b'5';
            }
        }
    }

    #[test]
    fn compare_scalar() {
        let mut state = 37u32;
        let mut buf = Vec::new();
        for i in 0..2048 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            let b = match (state >> 24) % 5 {
                0 => 0,
                1 | 2 => b'x',
                _ => 255,
            };
            buf.push(b);
            let Some((lines, hits)) = range(&buf, b'x', b'x', 0, false) else {
                return;
            };
            let expected =
                buf.split(|&b| b == 0).filter(|s| s.contains(&b'x')).count();
            assert_eq!(lines, expected as u64, "prefix {}", i + 1);
            assert_eq!(
                hits,
                buf.iter().filter(|&&b| b == b'x').count() as u64
            );
        }
    }
}
