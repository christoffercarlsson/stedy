use crate::memory::Wipe;

pub struct Block<const BLOCK_SIZE: usize> {
    buffer: [u8; BLOCK_SIZE],
    buffer_size: u32,
}

impl<const BLOCK_SIZE: usize> Clone for Block<BLOCK_SIZE> {
    fn clone(&self) -> Self {
        Self {
            buffer: self.buffer,
            buffer_size: self.buffer_size,
        }
    }

    fn clone_from(&mut self, source: &Self) {
        self.buffer = source.buffer;
        self.buffer_size = source.buffer_size;
    }
}

impl<const BLOCK_SIZE: usize> Drop for Block<BLOCK_SIZE> {
    fn drop(&mut self) {
        self.buffer.wipe();
    }
}

impl<const BLOCK_SIZE: usize> Block<BLOCK_SIZE> {
    pub fn new() -> Self {
        Self {
            buffer: [0u8; BLOCK_SIZE],
            buffer_size: 0,
        }
    }

    pub fn blocks(&mut self, data: &[u8], process: impl FnMut(&[u8; BLOCK_SIZE])) {
        self.split(data, 0, process);
    }

    pub fn blocks_except_last(&mut self, data: &[u8], process: impl FnMut(&[u8; BLOCK_SIZE])) {
        self.split(data, 1, process);
    }

    pub fn clear(&mut self) {
        self.buffer.wipe();
        self.buffer_size = 0;
    }

    pub fn remaining(&self) -> &[u8] {
        &self.buffer[..self.buffer_size as usize]
    }

    fn split(&mut self, data: &[u8], keep: usize, mut process: impl FnMut(&[u8; BLOCK_SIZE])) {
        let total = self.buffer_size as usize + data.len();
        if total < BLOCK_SIZE + keep {
            self.buffer_chunk(data);
            return;
        }
        let begin = BLOCK_SIZE - self.buffer_size as usize;
        let end = data.len() - keep - (total - keep) % BLOCK_SIZE;
        self.buffer_chunk(&data[..begin]);
        process(&self.buffer);
        self.clear();
        let (blocks, _) = data[begin..end].as_chunks::<BLOCK_SIZE>();
        for block in blocks {
            process(block);
        }
        self.buffer_chunk(&data[end..]);
    }

    fn buffer_chunk(&mut self, chunk: &[u8]) {
        let buffer_size = self.buffer_size as usize;
        self.buffer[buffer_size..buffer_size + chunk.len()].copy_from_slice(chunk);
        self.buffer_size += chunk.len() as u32;
    }
}
