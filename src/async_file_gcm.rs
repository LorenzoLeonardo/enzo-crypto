use std::path::Path;

use anyhow::{Result, anyhow};
use openssl::hash::MessageDigest;
use openssl::pkcs5;
use openssl::rand::rand_bytes;
use openssl::symm::{Cipher, Crypter, Mode};
use tokio::fs::File;
use tokio::io::{AsyncReadExt, BufReader};
use tokio::sync::mpsc::Sender;
use tokio::time::{Duration, Instant};

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12; // Recommended nonce size for GCM
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;

// PBKDF2 parameters (FIPS-compatible KDF)
const PBKDF2_ITER: usize = 100_000; // tune to target hardware

async fn derive_key_scrypt(password: &str, salt: &[u8]) -> Result<Vec<u8>> {
    // PBKDF2-HMAC-SHA256 for FIPS compatibility. Runs in blocking thread.
    let password = password.to_owned();
    let salt = salt.to_vec();
    let key = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
        let mut key = vec![0u8; KEY_LEN];
        pkcs5::pbkdf2_hmac(
            password.as_bytes(),
            &salt,
            PBKDF2_ITER,
            MessageDigest::sha256(),
            &mut key,
        )?;
        Ok(key)
    })
    .await
    .map_err(|e| anyhow!(e))??;

    Ok(key)
}

pub struct Progress(usize, usize); // bytes processed, total bytes
impl Progress {
    pub fn percentage(&self) -> f64 {
        if self.1 == 0 {
            0.0
        } else {
            (self.0 as f64 / self.1 as f64) * 100.0
        }
    }

    pub fn bytes_processed(&self) -> usize {
        self.0
    }

    pub fn total_bytes(&self) -> usize {
        self.1
    }
}

/// Encrypt large file with password and write output file with format:
/// [salt(16 bytes)] [nonce(12 bytes)] [ciphertext stream ...] [tag(16 bytes)]
pub async fn encrypt_file(
    input_path: &Path,
    output_path: &Path,
    password: &str,
    progress_tx: Sender<Progress>,
    interval: Duration,
) -> Result<()> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    rand_bytes(&mut salt)?;
    rand_bytes(&mut nonce)?;

    let key = derive_key_scrypt(password, &salt).await?;

    let cipher = Cipher::aes_256_gcm();

    let input = input_path.to_path_buf();
    let output = output_path.to_path_buf();
    let salt_bytes = salt.to_vec();
    let nonce_bytes = nonce.to_vec();
    let tx = progress_tx.clone();

    // Offload the CPU-heavy streaming Crypto I/O to a blocking thread
    tokio::task::spawn_blocking(move || -> Result<()> {
        use std::fs::File as StdFile;
        use std::io::{BufReader as StdBufReader, BufWriter as StdBufWriter, Read, Write};

        let mut crypter = Crypter::new(cipher, Mode::Encrypt, &key, Some(&nonce_bytes))?;
        crypter.pad(false);

        let mut infile = StdBufReader::new(StdFile::open(&input)?);
        let mut outfile = StdBufWriter::new(StdFile::create(&output)?);

        // Write salt and nonce at the start of output
        outfile.write_all(&salt_bytes)?;
        outfile.write_all(&nonce_bytes)?;

        let total_bytes = std::fs::metadata(&input)?.len() as usize;
        let mut total_bytes_read = 0usize;

        let mut buffer = [0u8; 4096];
        let mut ciphertext_chunk = vec![0u8; 4096 + cipher.block_size()];

        let mut last_sent = Instant::now();
        loop {
            let count = infile.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            total_bytes_read += count;
            let len = crypter.update(&buffer[..count], &mut ciphertext_chunk)?;
            outfile.write_all(&ciphertext_chunk[..len])?;

            if last_sent.elapsed() >= interval {
                // Blocking send is appropriate here
                let _ = tx.blocking_send(Progress(total_bytes_read, total_bytes));
                last_sent = Instant::now();
            }
        }

        let len = crypter.finalize(&mut ciphertext_chunk)?;
        outfile.write_all(&ciphertext_chunk[..len])?;

        let mut tag = [0u8; TAG_LEN];
        crypter.get_tag(&mut tag)?;
        outfile.write_all(&tag)?;

        outfile.flush()?;

        let _ = tx.blocking_send(Progress(total_bytes_read, total_bytes));

        Ok(())
    })
    .await
    .map_err(|e| anyhow!(e))??;

    Ok(())
}

/// Decrypt large file with password from file format:
/// [salt(16 bytes)] [nonce(12 bytes)] [ciphertext stream ...] [tag(16 bytes)]
pub async fn decrypt_file(
    input_path: &Path,
    output_path: &Path,
    password: &str,
    progress_tx: Sender<Progress>,
    interval: Duration,
) -> Result<()> {
    // Read salt and nonce from file start (async) so we can derive key without blocking
    let mut infile = BufReader::new(File::open(input_path).await?);
    let mut salt = [0u8; SALT_LEN];
    infile.read_exact(&mut salt).await?;
    let mut nonce = [0u8; NONCE_LEN];
    infile.read_exact(&mut nonce).await?;

    let metadata = infile.get_ref().metadata().await?;
    let file_size = metadata.len();
    let ciphertext_len = file_size as usize - SALT_LEN - NONCE_LEN - TAG_LEN;
    let total_bytes = ciphertext_len;

    let key = derive_key_scrypt(password, &salt).await?;

    let input = input_path.to_path_buf();
    let output = output_path.to_path_buf();
    let tx = progress_tx.clone();
    let nonce_bytes = nonce.to_vec();
    let key_bytes = key.clone();

    // Offload decryption streaming to blocking thread
    tokio::task::spawn_blocking(move || -> Result<()> {
        use std::fs::File as StdFile;
        use std::io::{
            BufReader as StdBufReader, BufWriter as StdBufWriter, Read, Seek, SeekFrom, Write,
        };

        let cipher = Cipher::aes_256_gcm();
        let mut crypter = Crypter::new(cipher, Mode::Decrypt, &key_bytes, Some(&nonce_bytes))?;
        crypter.pad(false);

        let mut infile = StdBufReader::new(StdFile::open(&input)?);
        // Seek to position just after salt+nonce
        infile.seek(SeekFrom::Start((SALT_LEN + NONCE_LEN) as u64))?;

        let mut outfile = StdBufWriter::new(StdFile::create(&output)?);

        let mut buffer = vec![0u8; 4096];
        let mut plaintext_chunk = vec![0u8; 4096 + cipher.block_size()];

        let mut total_read = 0usize;
        let mut last_sent = Instant::now();

        while total_read < ciphertext_len {
            let to_read = std::cmp::min(4096, ciphertext_len - total_read);
            let read_bytes = infile.read(&mut buffer[..to_read])?;
            if read_bytes == 0 {
                return Err(anyhow!("Unexpected end of file while reading ciphertext"));
            }
            total_read += read_bytes;

            let len = crypter.update(&buffer[..read_bytes], &mut plaintext_chunk)?;
            outfile.write_all(&plaintext_chunk[..len])?;

            if last_sent.elapsed() >= interval {
                let _ = tx.blocking_send(Progress(total_read, total_bytes));
                last_sent = Instant::now();
            }
        }

        // Read tag at end of file
        let mut tag = [0u8; TAG_LEN];
        infile.read_exact(&mut tag)?;
        crypter.set_tag(&tag)?;

        let len = crypter
            .finalize(&mut plaintext_chunk)
            .map_err(|_| anyhow!("Decryption failed: authentication tag mismatch"))?;
        outfile.write_all(&plaintext_chunk[..len])?;
        outfile.flush()?;

        let _ = tx.blocking_send(Progress(total_read, total_bytes));

        Ok(())
    })
    .await
    .map_err(|e| anyhow!(e))??;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use tokio::io::AsyncWriteExt;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn test_encrypt_decrypt_file_progress() -> Result<()> {
        use tokio::io::AsyncWriteExt;

        // Create a temporary directory
        let temp_dir = TempDir::new()?;
        let plain_path = temp_dir.path().join("plaintext.txt");
        let encrypted_path = temp_dir.path().join("encrypted.enc");
        let decrypted_path = temp_dir.path().join("decrypted.txt");

        // Write test data to plaintext file
        let test_data = b"The quick brown fox jumps over the lazy dog";
        let mut plain_file = tokio::fs::File::create(&plain_path).await?;
        plain_file.write_all(test_data).await?;
        plain_file.flush().await?;

        // --- Encryption ---
        let (enc_progress_tx, mut enc_progress_rx) = mpsc::channel::<Progress>(10);

        let enc_path_clone = plain_path.clone();
        let enc_output_clone = encrypted_path.clone();

        // Spawn encryption
        let enc_handle = tokio::spawn(async move {
            encrypt_file(
                &enc_path_clone,
                &enc_output_clone,
                "testpassword",
                enc_progress_tx,
                Duration::from_millis(500),
            )
            .await
        });

        // Collect progress concurrently
        let mut last_progress = None;
        while let Some(progress) = enc_progress_rx.recv().await {
            println!("Encryption Progress: {:.2}%", progress.percentage());
            assert!(progress.bytes_processed() <= progress.total_bytes());
            assert!(progress.percentage() <= 100.0);
            last_progress = Some(progress);
        }

        assert!(matches!(last_progress, Some(p) if (p.percentage() - 100.0).abs() < f64::EPSILON));

        // Wait for encryption to finish
        enc_handle.await??;

        // --- Decryption ---
        let (dec_progress_tx, mut dec_progress_rx) = mpsc::channel::<Progress>(10);

        let dec_input_clone = encrypted_path.clone();
        let dec_output_clone = decrypted_path.clone();

        // Spawn decryption
        let dec_handle = tokio::spawn(async move {
            decrypt_file(
                &dec_input_clone,
                &dec_output_clone,
                "testpassword",
                dec_progress_tx,
                Duration::from_millis(500),
            )
            .await
        });

        let mut last_dec_progress = None;
        while let Some(progress) = dec_progress_rx.recv().await {
            println!("Decryption Progress: {:.2}%", progress.percentage());
            assert!(progress.bytes_processed() <= progress.total_bytes());
            assert!(progress.percentage() <= 100.0);
            last_dec_progress = Some(progress);
        }

        assert!(
            matches!(last_dec_progress, Some(p) if (p.percentage() - 100.0).abs() < f64::EPSILON)
        );

        // Wait for decryption
        dec_handle.await??;

        // Validate decrypted content matches original
        let decrypted_data = tokio::fs::read(&decrypted_path).await?;
        assert_eq!(decrypted_data, test_data);

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_encrypt_does_not_block_runtime() -> Result<()> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        const CHUNK_SIZE: usize = 64 * 1024; // 64 KB
        const NUM_CHUNKS: usize = 128; // ~8 MB
        let chunk = vec![0xCDu8; CHUNK_SIZE];

        let temp_dir = TempDir::new()?;
        let plain_path = temp_dir.path().join("plain.bin");
        let encrypted_path = temp_dir.path().join("enc.bin");

        // generate file
        let mut f = tokio::fs::File::create(&plain_path).await?;
        for _ in 0..NUM_CHUNKS {
            f.write_all(&chunk).await?;
        }
        f.flush().await?;

        let counter = Arc::new(AtomicUsize::new(0));
        let c = counter.clone();

        // background monitor ticks every 10ms
        let monitor = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(10));
            loop {
                interval.tick().await;
                c.fetch_add(1, Ordering::SeqCst);
            }
        });

        // run encryption; drain progress channel so the blocking sender never stalls
        let (tx, mut rx) = mpsc::channel::<Progress>(8);
        let drain_handle = tokio::spawn(async move {
            while let Some(_p) = rx.recv().await {
                // intentionally ignore progress updates; we just need to keep the channel drained
            }
        });

        let enc_handle = tokio::spawn(async move {
            encrypt_file(
                &plain_path,
                &encrypted_path,
                "pw",
                tx,
                Duration::from_millis(200),
            )
            .await
        });

        enc_handle.await??;

        // stop monitor and drain task
        monitor.abort();
        drain_handle.abort();

        // read ticks
        let ticks = counter.load(Ordering::SeqCst);

        // expect monitor ticked at least a couple times during encryption; keep threshold forgiving
        assert!(
            ticks >= 2,
            "Monitor ticks too low: {} (runtime may have been blocked)",
            ticks
        );

        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_decrypt_does_not_block_runtime() -> Result<()> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        const CHUNK_SIZE: usize = 64 * 1024; // 64 KB
        const NUM_CHUNKS: usize = 128; // ~8 MB
        let chunk = vec![0xEFu8; CHUNK_SIZE];

        let temp_dir = TempDir::new()?;
        let plain_path = temp_dir.path().join("plain2.bin");
        let encrypted_path = temp_dir.path().join("enc2.bin");
        let decrypted_path = temp_dir.path().join("dec2.bin");

        // generate file
        let mut f = tokio::fs::File::create(&plain_path).await?;
        for _ in 0..NUM_CHUNKS {
            f.write_all(&chunk).await?;
        }
        f.flush().await?;

        // create encrypted file first
        let (tx1, mut _rx1) = mpsc::channel::<Progress>(8);
        encrypt_file(
            &plain_path,
            &encrypted_path,
            "pw",
            tx1,
            Duration::from_millis(200),
        )
        .await?;

        let counter = Arc::new(AtomicUsize::new(0));
        let c = counter.clone();

        // background monitor ticks every 10ms
        let monitor = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(10));
            loop {
                interval.tick().await;
                c.fetch_add(1, Ordering::SeqCst);
            }
        });

        // run decryption; drain progress channel so the blocking sender never stalls
        let (tx2, mut rx2) = mpsc::channel::<Progress>(8);
        let drain_handle2 = tokio::spawn(async move {
            while let Some(_p) = rx2.recv().await {
                // ignore
            }
        });

        let dec_handle = tokio::spawn(async move {
            decrypt_file(
                &encrypted_path,
                &decrypted_path,
                "pw",
                tx2,
                Duration::from_millis(200),
            )
            .await
        });

        dec_handle.await??;

        // stop monitor and drain task
        monitor.abort();
        drain_handle2.abort();

        // read ticks
        let ticks = counter.load(Ordering::SeqCst);

        // expect monitor ticked at least a couple times during decryption; keep threshold forgiving
        assert!(
            ticks >= 2,
            "Monitor ticks too low: {} (runtime may have been blocked)",
            ticks
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_encrypt_file_invalid_password_fails_decryption() -> Result<()> {
        use tokio::io::AsyncWriteExt;

        let temp_dir = TempDir::new()?;
        let plain_path = temp_dir.path().join("plaintext.txt");
        let encrypted_path = temp_dir.path().join("encrypted.enc");
        let decrypted_path = temp_dir.path().join("decrypted.txt");

        let test_data = b"Some sensitive data";
        let mut plain_file = tokio::fs::File::create(&plain_path).await?;
        plain_file.write_all(test_data).await?;
        plain_file.flush().await?;

        // --- Encrypt ---
        let (enc_progress_tx, _enc_progress_rx) = mpsc::channel::<Progress>(10);
        let encrypted_path_clone = encrypted_path.clone();
        let plain_path_clone = plain_path.clone();
        let enc_task = tokio::spawn(async move {
            encrypt_file(
                &plain_path_clone,
                &encrypted_path_clone,
                "correct_password",
                enc_progress_tx,
                Duration::from_millis(500),
            )
            .await
        });

        enc_task.await??;

        // --- Decrypt with WRONG password ---
        let (dec_progress_tx, _dec_progress_rx) = mpsc::channel::<Progress>(10);

        let dec_task = tokio::spawn(async move {
            decrypt_file(
                &encrypted_path,
                &decrypted_path,
                "wrong_password",
                dec_progress_tx,
                Duration::from_millis(500),
            )
            .await
        });

        let result = dec_task.await?;

        // Ensure failure
        assert!(result.is_err());

        Ok(())
    }

    #[tokio::test]
    async fn test_encrypt_decrypt_huge_file_progress() -> Result<()> {
        use tokio::task;

        const CHUNK_SIZE: usize = 32 * 1024; // 32 KB
        const NUM_CHUNKS: usize = 320; // ~10 MB
        let huge_chunk = vec![0xABu8; CHUNK_SIZE];

        let temp_dir = TempDir::new()?;
        let plain_path = temp_dir.path().join("plaintext.bin");
        let encrypted_path = temp_dir.path().join("encrypted.enc");
        let decrypted_path = temp_dir.path().join("decrypted.bin");

        // --- Generate ~10MB file ---
        let mut plain_file = tokio::fs::File::create(&plain_path).await?;
        for _ in 0..NUM_CHUNKS {
            plain_file.write_all(&huge_chunk).await?;
        }
        plain_file.flush().await?;

        // ---------------------------
        // Encrypt (spawned)
        // ---------------------------
        let (enc_tx, mut enc_rx) = mpsc::channel::<Progress>(32);

        let enc_task = task::spawn({
            let plain = plain_path.clone();
            let enc = encrypted_path.clone();
            async move {
                encrypt_file(
                    &plain,
                    &enc,
                    "testpassword",
                    enc_tx,
                    Duration::from_millis(500),
                )
                .await
            }
        });

        let mut last_enc = None;
        while let Some(p) = enc_rx.recv().await {
            println!("Enc: {:.2}%", p.percentage());
            last_enc = Some(p);
        }
        enc_task.await??;
        assert!(matches!(last_enc, Some(p) if (p.percentage() - 100.0).abs() < f64::EPSILON));

        // ---------------------------
        // Decrypt (spawned)
        // ---------------------------
        let (dec_tx, mut dec_rx) = mpsc::channel::<Progress>(32);

        let dec_task = task::spawn({
            let enc = encrypted_path.clone();
            let dec = decrypted_path.clone();
            async move {
                decrypt_file(
                    &enc,
                    &dec,
                    "testpassword",
                    dec_tx,
                    Duration::from_millis(500),
                )
                .await
            }
        });

        let mut last_dec = None;
        while let Some(p) = dec_rx.recv().await {
            println!("Dec: {:.2}%", p.percentage());
            last_dec = Some(p);
        }
        dec_task.await??;
        assert!(matches!(last_dec, Some(p) if (p.percentage() - 100.0).abs() < f64::EPSILON));

        // ---------------------------
        // Validate correctness
        // ---------------------------
        let original = tokio::fs::read(&plain_path).await?;
        let decrypted = tokio::fs::read(&decrypted_path).await?;
        assert_eq!(original, decrypted);

        Ok(())
    }
}
