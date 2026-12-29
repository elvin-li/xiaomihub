//! Deterministic, zero-dependency `xorshift64` PRNG shared by the fuzz unit tests.
//! Seeds and generated sequences must stay stable: tests pin them.

pub(crate) struct XorShift64(u64);

impl XorShift64 {
    pub(crate) fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    pub(crate) fn next_usize(&mut self, max: usize) -> usize {
        if max == 0 {
            return 0;
        }
        (self.next_u64() as usize) % max
    }

    pub(crate) fn fill_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&v[..n]);
        }
    }

    /// `edge_bytes` is the caller's per-target table of boundary byte values.
    pub(crate) fn mutate(&mut self, seeds: &[&[u8]], max_len: usize, edge_bytes: &[u8]) -> Vec<u8> {
        let mode = self.next_usize(10);
        if mode < 2 {
            let len = self.next_usize(max_len + 1);
            let mut buf = vec![0u8; len];
            self.fill_bytes(&mut buf);
            return buf;
        }
        let seed = seeds[self.next_usize(seeds.len())];
        let mut buf = seed.to_vec();
        match mode {
            2 | 3 => {
                let cut = self.next_usize(buf.len() + 1);
                buf.truncate(cut);
            }
            4 | 5 => {
                if !buf.is_empty() {
                    let flips = 1 + self.next_usize(4);
                    for _ in 0..flips {
                        let idx = self.next_usize(buf.len());
                        let bit = 1u8 << self.next_usize(8);
                        buf[idx] ^= bit;
                    }
                }
            }
            6 | 7 => {
                if !buf.is_empty() {
                    let count = 1 + self.next_usize(3);
                    for _ in 0..count {
                        let idx = self.next_usize(buf.len());
                        buf[idx] = edge_bytes[self.next_usize(edge_bytes.len())];
                    }
                }
            }
            8 => {
                if buf.is_empty() {
                    let n = 1 + self.next_usize(16);
                    buf.resize(n, 0);
                    self.fill_bytes(&mut buf);
                } else {
                    let start = self.next_usize(buf.len());
                    let avail = buf.len() - start;
                    let take = 1 + self.next_usize(avail.min(16));
                    let chunk = buf[start..start + take].to_vec();
                    if buf.len() + chunk.len() <= max_len {
                        let pos = self.next_usize(buf.len() + 1);
                        buf.splice(pos..pos, chunk);
                    }
                }
            }
            _ => {
                if !buf.is_empty() {
                    let start = self.next_usize(buf.len());
                    let avail = buf.len() - start;
                    let drop_len = 1 + self.next_usize(avail);
                    buf.drain(start..start + drop_len);
                }
            }
        }
        if buf.len() > max_len {
            buf.truncate(max_len);
        }
        buf
    }
}
