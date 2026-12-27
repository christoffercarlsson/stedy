use crate::{
    Error,
    hashes::{Blake2b512, Blake2bVar, Hasher},
    memory::{Wipe, Wiped, wipe},
};
#[cfg(feature = "std")]
use {
    core::ops::{Deref, DerefMut},
    std::thread,
};

pub struct Argon2;

impl Argon2 {
    #[cfg(feature = "std")]
    pub fn derive(
        params: Argon2Params,
        password: &[u8],
        salt: &[u8],
        secret: Option<&[u8]>,
        associated_data: Option<&[u8]>,
        output: &mut [u8],
    ) -> Result<(), Error> {
        params
            .validate(
                password,
                salt,
                secret.unwrap_or_default(),
                associated_data.unwrap_or_default(),
                output.len(),
            )
            .inspect_err(|_| wipe(output))?;
        let mut memory = Argon2Memory::try_from(params).inspect_err(|_| wipe(output))?;
        Self::derive_into(
            params,
            password,
            salt,
            secret,
            associated_data,
            &mut memory,
            output,
        )
        .inspect_err(|_| wipe(output))
    }

    pub fn derive_with_memory(
        params: Argon2Params,
        password: &[u8],
        salt: &[u8],
        secret: Option<&[u8]>,
        associated_data: Option<&[u8]>,
        memory: &mut [Argon2Block],
        output: &mut [u8],
    ) -> Result<(), Error> {
        let result = Self::derive_into(
            params,
            password,
            salt,
            secret,
            associated_data,
            memory,
            output,
        );
        memory.wipe();
        result.inspect_err(|_| wipe(output))
    }

    fn derive_into(
        params: Argon2Params,
        password: &[u8],
        salt: &[u8],
        secret: Option<&[u8]>,
        associated_data: Option<&[u8]>,
        memory: &mut [Argon2Block],
        output: &mut [u8],
    ) -> Result<(), Error> {
        let secret = secret.unwrap_or_default();
        let associated_data = associated_data.unwrap_or_default();
        params.validate(password, salt, secret, associated_data, output.len())?;
        if memory.len() < params.blocks() {
            return Err(Error::Misuse);
        }
        let memory = &mut memory[..params.blocks()];
        let mut h0 = Wiped::new([0u8; 64]);
        params.initial_hash(password, salt, secret, associated_data, output, &mut h0);
        params.fill_first_blocks(memory, &h0);
        #[cfg(feature = "std")]
        params.fill_memory_parallel(memory)?;
        #[cfg(not(feature = "std"))]
        params.fill_memory(memory);
        params.calculate_output(memory, output);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    variant: Argon2Variant,
    memory: u32,
    passes: u32,
    lanes: u32,
    threads: u32,
}

impl Argon2Params {
    #[must_use]
    pub const fn new(variant: Argon2Variant) -> Self {
        Self {
            variant,
            memory: 1 << 16,
            passes: 3,
            lanes: 4,
            threads: 4,
        }
    }

    #[must_use]
    pub const fn variant(mut self, variant: Argon2Variant) -> Self {
        self.variant = variant;
        self
    }

    #[must_use]
    pub const fn memory(mut self, memory: u32) -> Self {
        self.memory = memory;
        self
    }

    #[must_use]
    pub const fn passes(mut self, passes: u32) -> Self {
        self.passes = passes;
        self
    }

    #[must_use]
    pub const fn lanes(mut self, lanes: u32) -> Self {
        self.lanes = lanes;
        self
    }

    #[must_use]
    pub const fn threads(mut self, threads: u32) -> Self {
        self.threads = threads;
        self
    }

    #[must_use]
    pub const fn blocks(&self) -> usize {
        let lanes = self.lanes as usize;
        if lanes == 0 {
            return 0;
        }
        (self.memory as usize) / (Self::SLICES * lanes) * Self::SLICES * lanes
    }
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self::new(Argon2Variant::Argon2id)
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Argon2Variant {
    Argon2d = 0,
    Argon2i = 1,
    Argon2id = 2,
}

impl Argon2Params {
    const SLICES: usize = 4;
    const VERSION: u32 = 0x13;
    const MAX_INPUT_SIZE: u64 = u32::MAX as u64;

    fn validate(
        &self,
        password: &[u8],
        salt: &[u8],
        secret: &[u8],
        associated_data: &[u8],
        output_length: usize,
    ) -> Result<(), Error> {
        if self.lanes == 0
            || self.lanes >= 1 << 24
            || self.memory / 8 < self.lanes
            || self.passes == 0
            || self.threads == 0
            || salt.len() < 8
            || output_length < 4
            || password.len() as u64 > Self::MAX_INPUT_SIZE
            || salt.len() as u64 > Self::MAX_INPUT_SIZE
            || secret.len() as u64 > Self::MAX_INPUT_SIZE
            || associated_data.len() as u64 > Self::MAX_INPUT_SIZE
            || output_length as u64 > Self::MAX_INPUT_SIZE
        {
            return Err(Error::Misuse);
        }
        Ok(())
    }

    fn lane_length(&self) -> usize {
        self.blocks() / self.lanes as usize
    }

    fn segment_length(&self) -> usize {
        self.lane_length() / Self::SLICES
    }

    fn initial_hash(
        &self,
        password: &[u8],
        salt: &[u8],
        secret: &[u8],
        associated_data: &[u8],
        output: &[u8],
        h0: &mut [u8; 64],
    ) {
        let mut hasher = <Blake2b512 as Hasher>::new();
        hasher.update(&self.lanes.to_le_bytes());
        hasher.update(&(output.len() as u32).to_le_bytes());
        hasher.update(&self.memory.to_le_bytes());
        hasher.update(&self.passes.to_le_bytes());
        hasher.update(&Self::VERSION.to_le_bytes());
        hasher.update(&(self.variant as u32).to_le_bytes());
        hasher.update(&(password.len() as u32).to_le_bytes());
        hasher.update(password);
        hasher.update(&(salt.len() as u32).to_le_bytes());
        hasher.update(salt);
        hasher.update(&(secret.len() as u32).to_le_bytes());
        hasher.update(secret);
        hasher.update(&(associated_data.len() as u32).to_le_bytes());
        hasher.update(associated_data);
        hasher.finalize_into(h0);
    }

    fn fill_first_blocks(&self, memory: &mut [Argon2Block], h0: &[u8; 64]) {
        let lane_length = self.lane_length();
        let mut bytes = Wiped::new([0u8; Argon2Block::SIZE]);
        for lane in 0..self.lanes {
            for column in 0u32..2 {
                Self::hash_variable(
                    &[h0, &column.to_le_bytes(), &lane.to_le_bytes()],
                    bytes.as_mut(),
                );
                memory[(lane as usize) * lane_length + column as usize].read_bytes(&bytes);
            }
        }
    }

    fn fill_memory(&self, memory: &mut [Argon2Block]) {
        let lanes = self.lanes as usize;
        let passes = self.passes as usize;
        let segment_length = self.segment_length();
        for pass in 0..passes {
            for slice in 0..Self::SLICES {
                for lane in 0..lanes {
                    let segment_index = lane * Self::SLICES + slice;
                    let (before, rest) = memory.split_at_mut(segment_index * segment_length);
                    let (current, after) = rest.split_at_mut(segment_length);
                    let mut view = Argon2Segment {
                        segment_length,
                        segment_index,
                        current,
                        reference_area: Argon2ReferenceArea::Split { before, after },
                    };
                    self.fill_segment(&mut view, pass, lane, slice);
                }
            }
        }
    }

    #[cfg(feature = "std")]
    fn fill_memory_parallel(&self, memory: &mut [Argon2Block]) -> Result<(), Error> {
        if self.threads == 1 {
            self.fill_memory(memory);
            return Ok(());
        }
        let lanes = self.lanes as usize;
        let passes = self.passes as usize;
        let threads = (self.threads as usize).min(lanes);
        let segment_length = self.segment_length();
        for pass in 0..passes {
            for slice in 0..Self::SLICES {
                let mut current = Vec::new();
                let mut finished = Vec::new();
                current
                    .try_reserve_exact(lanes)
                    .map_err(|_| Error::LimitExceeded)?;
                finished
                    .try_reserve_exact(lanes * Self::SLICES)
                    .map_err(|_| Error::LimitExceeded)?;
                for (i, segment) in memory.chunks_mut(segment_length).enumerate() {
                    if i % Self::SLICES == slice {
                        finished.push(None);
                        current.push(segment);
                    } else {
                        finished.push(Some(&*segment));
                    }
                }
                for (batch, segments) in current.chunks_mut(threads).enumerate() {
                    let spawned = thread::scope(|scope| {
                        segments.iter_mut().enumerate().all(|(i, segment)| {
                            let lane = batch * threads + i;
                            let mut view = Argon2Segment {
                                segment_length,
                                segment_index: lane * Self::SLICES + slice,
                                current: segment,
                                reference_area: Argon2ReferenceArea::Finished(&finished),
                            };
                            thread::Builder::new()
                                .spawn_scoped(scope, move || {
                                    self.fill_segment(&mut view, pass, lane, slice);
                                })
                                .is_ok()
                        })
                    });
                    if !spawned {
                        return Err(Error::LimitExceeded);
                    }
                }
            }
        }
        Ok(())
    }

    fn fill_segment(&self, view: &mut Argon2Segment<'_>, pass: usize, lane: usize, slice: usize) {
        let segment_length = self.segment_length();
        let lane_length = self.lane_length();
        let data_independent = self.is_data_independent(pass, slice);
        let mut addresses = Argon2Block::ZERO;
        let mut block = Wiped::new(Argon2Block::ZERO);
        let mut input = self.address_input(pass, lane, slice);
        let start = if pass == 0 && slice == 0 { 2 } else { 0 };
        let first = lane * lane_length + slice * segment_length;
        for index in start..segment_length {
            let current = first + index;
            let previous = if index == 0 && slice == 0 {
                current + lane_length - 1
            } else {
                current - 1
            };
            let j = if data_independent {
                Self::next_address(&mut addresses, &mut input, start, index)
            } else {
                view.block(previous).0[0]
            };
            let reference = self.reference_block(j, pass, lane, slice, index);
            Argon2Block::compress(view.block(previous), view.block(reference), &mut block);
            let destination = view.block_mut(current);
            if pass == 0 {
                destination.0 = block.0;
            } else {
                destination.xor(&block);
            }
        }
    }

    fn is_data_independent(&self, pass: usize, slice: usize) -> bool {
        match self.variant {
            Argon2Variant::Argon2d => false,
            Argon2Variant::Argon2i => true,
            Argon2Variant::Argon2id => pass == 0 && slice < Self::SLICES / 2,
        }
    }

    fn address_input(&self, pass: usize, lane: usize, slice: usize) -> Argon2Block {
        let mut input = Argon2Block::ZERO;
        input.0[0] = pass as u64;
        input.0[1] = lane as u64;
        input.0[2] = slice as u64;
        input.0[3] = self.blocks() as u64;
        input.0[4] = u64::from(self.passes);
        input.0[5] = self.variant as u64;
        input
    }

    fn next_address(
        addresses: &mut Argon2Block,
        input: &mut Argon2Block,
        start: usize,
        index: usize,
    ) -> u64 {
        if index == start || index.is_multiple_of(Argon2Block::WORDS) {
            input.0[6] += 1;
            let mut first = Argon2Block::ZERO;
            Argon2Block::compress(&Argon2Block::ZERO, input, &mut first);
            Argon2Block::compress(&Argon2Block::ZERO, &first, addresses);
        }
        addresses.0[index % Argon2Block::WORDS]
    }

    fn reference_block(
        &self,
        j: u64,
        pass: usize,
        lane: usize,
        slice: usize,
        index: usize,
    ) -> usize {
        let lanes = self.lanes as usize;
        let j1 = j as u32;
        let j2 = (j >> 32) as u32;
        let reference_lane = if pass == 0 && slice == 0 {
            lane
        } else {
            (j2 as usize) % lanes
        };
        let reference = self.reference_index(pass, slice, index, j1, reference_lane == lane);
        reference_lane * self.lane_length() + reference
    }

    fn reference_index(
        &self,
        pass: usize,
        slice: usize,
        index: usize,
        j1: u32,
        same_lane: bool,
    ) -> usize {
        let segment_length = self.segment_length();
        let lane_length = self.lane_length();
        let mut area = if pass == 0 {
            slice * segment_length
        } else {
            lane_length - segment_length
        };
        if same_lane {
            area += index;
        }
        if same_lane || index == 0 {
            area -= 1;
        }
        let x = (u64::from(j1) * u64::from(j1)) >> 32;
        let y = ((area as u64) * x) >> 32;
        let z = area - 1 - y as usize;
        let start = if pass == 0 || slice == Self::SLICES - 1 {
            0
        } else {
            (slice + 1) * segment_length
        };
        (start + z) % lane_length
    }

    fn calculate_output(&self, memory: &[Argon2Block], output: &mut [u8]) {
        let lanes = self.lanes as usize;
        let lane_length = self.lane_length();
        let mut c = Wiped::new(memory[lane_length - 1].clone());
        for lane in 1..lanes {
            c.xor(&memory[lane * lane_length + lane_length - 1]);
        }
        let mut bytes = Wiped::new([0u8; Argon2Block::SIZE]);
        c.write_bytes(&mut bytes);
        Self::hash_variable(&[bytes.as_ref()], output);
    }

    fn hash_variable(inputs: &[&[u8]], output: &mut [u8]) {
        if output.len() <= 64 {
            Self::hash_prefixed(inputs, output.len(), output);
            return;
        }
        let mut v = Wiped::new([0u8; 64]);
        Self::hash_prefixed(inputs, output.len(), v.as_mut());
        let halves = (output.len() - 33) / 32;
        let (head, tail) = output.split_at_mut(32 * halves);
        for (i, chunk) in head.chunks_mut(32).enumerate() {
            if i > 0 {
                let mut hasher = Blake2b512::default();
                hasher.update(v.as_ref());
                hasher.finalize_into(&mut v);
            }
            chunk.copy_from_slice(&v[..32]);
        }
        let mut hasher = Blake2bVar::new(None, tail.len()).expect("H' digest length is 1 to 64");
        hasher.update(v.as_ref());
        hasher.finalize_into(tail);
    }

    fn hash_prefixed(inputs: &[&[u8]], length: usize, digest: &mut [u8]) {
        let mut hasher = Blake2bVar::new(None, digest.len()).expect("H' digest length is 1 to 64");
        hasher.update(&(length as u32).to_le_bytes());
        for input in inputs {
            hasher.update(input);
        }
        hasher.finalize_into(digest);
    }
}

#[derive(Clone)]
#[repr(transparent)]
pub struct Argon2Block([u64; Self::WORDS]);

impl Wipe for Argon2Block {
    fn wipe(&mut self) {
        self.0.wipe();
    }
}

impl Argon2Block {
    const ZERO: Self = Self([0; Self::WORDS]);

    #[must_use]
    pub const fn new() -> Self {
        Self::ZERO
    }
}

impl Default for Argon2Block {
    fn default() -> Self {
        Self::ZERO
    }
}

#[cfg(feature = "std")]
struct Argon2Memory(Vec<Argon2Block>);

#[cfg(feature = "std")]
impl Drop for Argon2Memory {
    fn drop(&mut self) {
        self.0.as_mut_slice().wipe();
    }
}

#[cfg(feature = "std")]
impl TryFrom<Argon2Params> for Argon2Memory {
    type Error = Error;

    fn try_from(params: Argon2Params) -> Result<Self, Error> {
        let mut blocks = Vec::new();
        blocks
            .try_reserve_exact(params.blocks())
            .map_err(|_| Error::LimitExceeded)?;
        blocks.resize(params.blocks(), Argon2Block::ZERO);
        Ok(Self(blocks))
    }
}

#[cfg(feature = "std")]
impl Deref for Argon2Memory {
    type Target = [Argon2Block];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(feature = "std")]
impl DerefMut for Argon2Memory {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

struct Argon2Segment<'a> {
    segment_length: usize,
    segment_index: usize,
    current: &'a mut [Argon2Block],
    reference_area: Argon2ReferenceArea<'a>,
}

enum Argon2ReferenceArea<'a> {
    Split {
        before: &'a [Argon2Block],
        after: &'a [Argon2Block],
    },
    #[cfg(feature = "std")]
    Finished(&'a [Option<&'a [Argon2Block]>]),
}

impl Argon2Segment<'_> {
    fn block(&self, index: usize) -> &Argon2Block {
        let segment = index / self.segment_length;
        let offset = index % self.segment_length;
        if segment == self.segment_index {
            return &self.current[offset];
        }
        match self.reference_area {
            Argon2ReferenceArea::Split { before, after } => {
                if segment < self.segment_index {
                    &before[index]
                } else {
                    &after[index - (self.segment_index + 1) * self.segment_length]
                }
            }
            #[cfg(feature = "std")]
            Argon2ReferenceArea::Finished(finished) => {
                let segment = finished[segment].expect("in-progress segments are never referenced");
                &segment[offset]
            }
        }
    }

    fn block_mut(&mut self, index: usize) -> &mut Argon2Block {
        &mut self.current[index % self.segment_length]
    }
}

impl Argon2Block {
    const WORDS: usize = 128;
    const SIZE: usize = Self::WORDS * 8;
    const MASK: u64 = (1 << 32) - 1;

    fn read_bytes(&mut self, bytes: &[u8; Self::SIZE]) {
        let (chunks, _) = bytes.as_chunks::<8>();
        for (i, chunk) in chunks.iter().enumerate() {
            self.0[i] = u64::from_le_bytes(*chunk);
        }
    }

    fn write_bytes(&self, bytes: &mut [u8; Self::SIZE]) {
        let (chunks, _) = bytes.as_chunks_mut::<8>();
        for (i, chunk) in chunks.iter_mut().enumerate() {
            chunk.copy_from_slice(&self.0[i].to_le_bytes());
        }
    }

    fn compress(x: &Self, y: &Self, q: &mut Self) {
        q.0 = x.0;
        q.xor(y);
        let (chunks, _) = q.0.as_chunks_mut::<16>();
        for chunk in chunks {
            Self::permute(chunk);
        }
        let mut v = Wiped::new([0u64; 16]);
        for column in 0..8 {
            for k in 0..8 {
                v[2 * k] = q.0[16 * k + 2 * column];
                v[2 * k + 1] = q.0[16 * k + 2 * column + 1];
            }
            Self::permute(&mut v);
            for k in 0..8 {
                q.0[16 * k + 2 * column] = v[2 * k];
                q.0[16 * k + 2 * column + 1] = v[2 * k + 1];
            }
        }
        q.xor(x);
        q.xor(y);
    }

    fn permute(v: &mut [u64; 16]) {
        Self::g(v, 0, 4, 8, 12);
        Self::g(v, 1, 5, 9, 13);
        Self::g(v, 2, 6, 10, 14);
        Self::g(v, 3, 7, 11, 15);
        Self::g(v, 0, 5, 10, 15);
        Self::g(v, 1, 6, 11, 12);
        Self::g(v, 2, 7, 8, 13);
        Self::g(v, 3, 4, 9, 14);
    }

    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize) {
        v[a] = Self::mix(v[a], v[b]);
        v[d] = (v[d] ^ v[a]).rotate_right(32);
        v[c] = Self::mix(v[c], v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(24);
        v[a] = Self::mix(v[a], v[b]);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = Self::mix(v[c], v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(63);
    }

    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn mix(a: u64, b: u64) -> u64 {
        a.wrapping_add(b)
            .wrapping_add(((a & Self::MASK) * (b & Self::MASK)) << 1)
    }

    fn xor(&mut self, rhs: &Self) {
        for (a, b) in self.0.iter_mut().zip(&rhs.0) {
            *a ^= b;
        }
    }
}

#[cfg(test)]
#[allow(clippy::large_stack_arrays)]
mod tests {
    use {super::*, hex_literal::hex};

    // https://datatracker.ietf.org/doc/html/rfc9106#section-5

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_argon2d() {
        let params = Argon2Params::new(Argon2Variant::Argon2d).memory(32);
        let password = [1u8; 32];
        let salt = [2u8; 16];
        let secret = [3u8; 8];
        let associated_data = [4u8; 12];
        for params in [params.threads(1), params] {
            let mut memory = [const { Argon2Block::new() }; 32];
            let mut output = [0u8; 32];
            Argon2::derive_with_memory(
                params,
                &password,
                &salt,
                Some(&secret),
                Some(&associated_data),
                &mut memory,
                &mut output,
            )
            .unwrap();
            assert_eq!(
                output,
                hex!("512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb")
            );
            #[cfg(feature = "std")]
            {
                let mut output = [0u8; 32];
                Argon2::derive(
                    params,
                    &password,
                    &salt,
                    Some(&secret),
                    Some(&associated_data),
                    &mut output,
                )
                .unwrap();
                assert_eq!(
                    output,
                    hex!("512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb")
                );
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_argon2i() {
        let params = Argon2Params::new(Argon2Variant::Argon2i).memory(32);
        let password = [1u8; 32];
        let salt = [2u8; 16];
        let secret = [3u8; 8];
        let associated_data = [4u8; 12];
        for params in [params.threads(1), params] {
            let mut memory = [const { Argon2Block::new() }; 32];
            let mut output = [0u8; 32];
            Argon2::derive_with_memory(
                params,
                &password,
                &salt,
                Some(&secret),
                Some(&associated_data),
                &mut memory,
                &mut output,
            )
            .unwrap();
            assert_eq!(
                output,
                hex!("c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8")
            );
            #[cfg(feature = "std")]
            {
                let mut output = [0u8; 32];
                Argon2::derive(
                    params,
                    &password,
                    &salt,
                    Some(&secret),
                    Some(&associated_data),
                    &mut output,
                )
                .unwrap();
                assert_eq!(
                    output,
                    hex!("c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8")
                );
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_argon2id() {
        let params = Argon2Params::new(Argon2Variant::Argon2id).memory(32);
        let password = [1u8; 32];
        let salt = [2u8; 16];
        let secret = [3u8; 8];
        let associated_data = [4u8; 12];
        for params in [params.threads(1), params] {
            let mut memory = [const { Argon2Block::new() }; 32];
            let mut output = [0u8; 32];
            Argon2::derive_with_memory(
                params,
                &password,
                &salt,
                Some(&secret),
                Some(&associated_data),
                &mut memory,
                &mut output,
            )
            .unwrap();
            assert_eq!(
                output,
                hex!("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
            );
            #[cfg(feature = "std")]
            {
                let mut output = [0u8; 32];
                Argon2::derive(
                    params,
                    &password,
                    &salt,
                    Some(&secret),
                    Some(&associated_data),
                    &mut output,
                )
                .unwrap();
                assert_eq!(
                    output,
                    hex!("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
                );
            }
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn test_argon2_wipes_output_on_error() {
        let params = Argon2Params::new(Argon2Variant::Argon2id).memory(32);
        let mut output = [0xffu8; 32];
        assert_eq!(
            Argon2::derive(params, &[1u8; 32], &[2u8; 4], None, None, &mut output),
            Err(Error::Misuse)
        );
        assert_eq!(output, [0u8; 32]);
    }

    #[test]
    fn test_argon2_with_memory_wipes_output_on_error() {
        let params = Argon2Params::new(Argon2Variant::Argon2id).memory(32);
        let mut memory = [const { Argon2Block::new() }; 32];
        let mut output = [0xffu8; 32];
        assert_eq!(
            Argon2::derive_with_memory(
                params,
                &[1u8; 32],
                &[2u8; 4],
                None,
                None,
                &mut memory,
                &mut output
            ),
            Err(Error::Misuse)
        );
        assert_eq!(output, [0u8; 32]);
        let mut output = [0xffu8; 32];
        assert_eq!(
            Argon2::derive_with_memory(
                params,
                &[1u8; 32],
                &[2u8; 16],
                None,
                None,
                &mut memory[..31],
                &mut output
            ),
            Err(Error::Misuse)
        );
        assert_eq!(output, [0u8; 32]);
    }

    #[test]
    fn test_argon2_with_memory_wipes_memory() {
        let params = Argon2Params::new(Argon2Variant::Argon2id).memory(32);
        let mut memory = [const { Argon2Block::new() }; 32];
        let mut output = [0u8; 32];
        Argon2::derive_with_memory(
            params,
            &[1u8; 32],
            &[2u8; 16],
            None,
            None,
            &mut memory,
            &mut output,
        )
        .unwrap();
        assert!(memory.iter().all(|block| block.0 == [0u64; 128]));
    }
}
