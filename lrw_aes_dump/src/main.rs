use aes::cipher::{generic_array::GenericArray, BlockDecrypt, KeyInit};
use aes::Aes256;
use std::env;
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

const CHUNK_SIZE: usize = 8 * 1024 * 1024;

fn usage() -> ! {
    eprintln!(
        "usage: lrw_aes_dump <input> <output> <data_offset_hex> <aes_key_hex> <lrw_key_hex> [bytes_to_decrypt_hex]"
    );
    std::process::exit(2);
}

fn parse_hex_bytes(text: &str, expected_len: usize) -> Result<Vec<u8>, String> {
    if text.len() != expected_len * 2 {
        return Err(format!(
            "expected {} hex chars, got {}",
            expected_len * 2,
            text.len()
        ));
    }

    let mut out = Vec::with_capacity(expected_len);
    let bytes = text.as_bytes();
    let hex_val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };

    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_val(bytes[i]).ok_or_else(|| "invalid hex".to_string())?;
        let lo = hex_val(bytes[i + 1]).ok_or_else(|| "invalid hex".to_string())?;
        out.push((hi << 4) | lo);
    }

    Ok(out)
}

fn parse_u64(text: &str) -> Result<u64, String> {
    if let Some(rest) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(rest, 16).map_err(|e| e.to_string())
    } else {
        text.parse::<u64>().map_err(|e| e.to_string())
    }
}

fn gf_mul128(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut la = *a;
    let mut p = [0u8; 16];

    for bit in 0..128 {
        let byte_i = (127 - bit) / 8;
        let mask = 0x80 >> ((127 - bit) % 8);
        if b[byte_i] & mask != 0 {
            for i in 0..16 {
                p[i] ^= la[i];
            }
        }

        let carry = la[0] & 0x80;
        let mut x = 0u8;
        for i in (0..16).rev() {
            let xx = (la[i] & 0x80) >> 7;
            la[i] = ((la[i] << 1) & 0xff) | x;
            x = xx;
        }
        if carry != 0 {
            la[15] ^= 0x87;
        }
    }

    p
}

fn xor_in_place(dst: &mut [u8; 16], src: &[u8; 16]) {
    for i in 0..16 {
        dst[i] ^= src[i];
    }
}

fn index_to_block(index: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[8..16].copy_from_slice(&index.to_be_bytes());
    out
}

fn precompute_basis(lrw_key: &[u8; 16]) -> [[u8; 16]; 64] {
    let mut basis = [[0u8; 16]; 64];
    for bit in 0..64 {
        let mut b = [0u8; 16];
        let byte_index = 15 - (bit / 8);
        b[byte_index] = 1u8 << (bit % 8);
        basis[bit] = gf_mul128(lrw_key, &b);
    }
    basis
}

fn update_tweak(mut tweak: [u8; 16], delta: u64, basis: &[[u8; 16]; 64]) -> [u8; 16] {
    let mut d = delta;
    while d != 0 {
        let bit = d.trailing_zeros() as usize;
        xor_in_place(&mut tweak, &basis[bit]);
        d &= d - 1;
    }
    tweak
}

fn decrypt_chunk_ecb_aes256(
    cipher: &Aes256,
    chunk: &[u8],
    start_block_index: u64,
    lrw_key: &[u8; 16],
    basis: &[[u8; 16]; 64],
) -> Vec<u8> {
    let mut out = vec![0u8; chunk.len()];
    let mut tweak = gf_mul128(lrw_key, &index_to_block(start_block_index));
    let mut block_index = start_block_index;

    for (src, dst) in chunk.chunks_exact(16).zip(out.chunks_exact_mut(16)) {
        let mut block = [0u8; 16];
        block.copy_from_slice(src);
        xor_in_place(&mut block, &tweak);
        let mut ga = GenericArray::clone_from_slice(&block);
        cipher.decrypt_block(&mut ga);
        block.copy_from_slice(&ga);
        xor_in_place(&mut block, &tweak);
        dst.copy_from_slice(&block);

        let next_block_index = block_index + 1;
        let delta = block_index ^ next_block_index;
        tweak = update_tweak(tweak, delta, basis);
        block_index = next_block_index;
    }

    out
}

fn main() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 6 && args.len() != 7 {
        usage();
    }

    let input = PathBuf::from(&args[1]);
    let output = PathBuf::from(&args[2]);
    let data_offset = parse_u64(&args[3])?;
    let aes_key = parse_hex_bytes(&args[4], 32)?;
    let lrw_key = parse_hex_bytes(&args[5], 16)?;
    let requested_size = if args.len() == 7 {
        Some(parse_u64(&args[6])?)
    } else {
        None
    };

    let mut aes_key_arr = [0u8; 32];
    aes_key_arr.copy_from_slice(&aes_key);
    let mut lrw_key_arr = [0u8; 16];
    lrw_key_arr.copy_from_slice(&lrw_key);

    let cipher = Aes256::new(GenericArray::from_slice(&aes_key_arr));
    let basis = precompute_basis(&lrw_key_arr);

    let mut src = File::open(&input).map_err(|e| e.to_string())?;
    let total_size = src.metadata().map_err(|e| e.to_string())?.len();
    if data_offset > total_size {
        return Err("data offset beyond input size".to_string());
    }
    let remaining = total_size - data_offset;
    let bytes_to_decrypt = requested_size.unwrap_or(remaining);
    if bytes_to_decrypt > remaining {
        return Err("requested size exceeds input tail".to_string());
    }
    if bytes_to_decrypt % 16 != 0 {
        return Err("bytes to decrypt must be 16-byte aligned".to_string());
    }

    src.seek(SeekFrom::Start(data_offset))
        .map_err(|e| e.to_string())?;
    let mut dst = BufWriter::new(File::create(&output).map_err(|e| e.to_string())?);

    let mut left = bytes_to_decrypt;
    let mut block_index = 1u64;
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut done = 0u64;

    while left != 0 {
        let want = usize::try_from(left.min(CHUNK_SIZE as u64)).unwrap();
        src.read_exact(&mut buf[..want]).map_err(|e| e.to_string())?;
        let plain =
            decrypt_chunk_ecb_aes256(&cipher, &buf[..want], block_index, &lrw_key_arr, &basis);
        dst.write_all(&plain).map_err(|e| e.to_string())?;
        block_index += (want / 16) as u64;
        left -= want as u64;
        done += want as u64;

        if done % (128 * 1024 * 1024) as u64 == 0 || left == 0 {
            eprintln!("decrypted {} / {} bytes", done, bytes_to_decrypt);
        }
    }

    dst.flush().map_err(|e| e.to_string())?;
    Ok(())
}
