//! Inspect a real DPAPI-NG blob: `msLAPS-EncryptedPassword`, or a gMSA/dMSA managed-password
//! blob, straight off the wire.
//!
//! ```text
//! cargo run --example inspect_blob -- laps.bin            # with the LAPS 16-byte header
//! cargo run --example inspect_blob -- --raw enveloped.bin # bare CMS EnvelopedData
//! ```
//!
//! Everything printed here is derived without any key: which KDS root key and tree node the
//! content was wrapped for is public metadata. Decryption needs a `GetKey` response, which is
//! an RPC call this crate deliberately does not make.

use dpapi_ng::{cms::ProtectedBlob, LapsBlob};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let raw_mode = args.iter().any(|a| a == "--raw");
    let Some(path) = args.iter().find(|a| !a.starts_with("--")) else {
        eprintln!("usage: inspect_blob [--raw] <blob.bin>");
        return ExitCode::FAILURE;
    };

    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {path}: {e}");
            return ExitCode::FAILURE;
        }
    };

    let blob_bytes = if raw_mode {
        bytes
    } else {
        match LapsBlob::parse(&bytes) {
            Ok(l) => {
                println!(
                    "LAPS header: updated {} (FILETIME {}), {} byte blob",
                    filetime_to_iso(l.update_timestamp),
                    l.update_timestamp,
                    l.blob.len()
                );
                l.blob
            }
            Err(e) => {
                eprintln!(
                    "not a LAPS attribute value ({e}); retry with --raw if this is a bare CMS blob"
                );
                return ExitCode::FAILURE;
            }
        }
    };

    let blob = match ProtectedBlob::parse(&blob_bytes) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("CMS parse failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let id = &blob.key_identifier;
    println!("key identifier");
    println!("  version            {}", id.version);
    println!(
        "  flags              {:#010x}{}",
        id.flags,
        if id.is_public_key() {
            " (public key)"
        } else {
            ""
        }
    );
    println!("  root key           {}", id.root_key_id);
    println!(
        "  tree node          L0 {} · L1 {} · L2 {}",
        id.l0, id.l1, id.l2
    );
    println!("  kdf                {} ", id.kdf_algorithm);
    match id.hash() {
        Ok(h) => println!("  kdf hash           {}", h.name()),
        Err(e) => println!("  kdf hash           UNPARSED: {e}"),
    }
    println!("  secret algorithm   {}", id.secret_algorithm);
    println!(
        "  private/public len {} / {}",
        id.private_key_length, id.public_key_length
    );
    println!(
        "  domain / forest    {} / {}",
        id.domain_name, id.forest_name
    );
    println!("content");
    println!("  key wrap           {}", blob.key_wrap_oid);
    println!("  content cipher     {}", blob.content_cipher_oid);
    println!(
        "  nonce              {} ({} bytes)",
        hex(&blob.nonce),
        blob.nonce.len()
    );
    println!("  tag length         {}", blob.tag_len);
    println!("  wrapped key        {} bytes", blob.encrypted_key.len());
    println!(
        "  ciphertext         {} bytes",
        blob.encrypted_content.len()
    );
    println!(
        "\nTo decrypt: ask a DC for root key {} at L0 {} (MS-GKDI GetKey), then\n\
         GroupKeyEnvelope::parse(response) and dpapi_ng::decrypt(&blob, &envelope).",
        id.root_key_id, id.l0
    );

    ExitCode::SUCCESS
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// FILETIME → a readable UTC stamp, without pulling in a date crate.
fn filetime_to_iso(ft: u64) -> String {
    let unix = (ft / 10_000_000) as i64 - 11_644_473_600;
    if unix <= 0 {
        return "never".into();
    }
    let (mut days, secs) = (unix / 86_400, unix % 86_400);
    let (mut y, mut m) = (1970i64, 1i64);
    loop {
        let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        let len = if leap { 366 } else { 365 };
        if days < len {
            break;
        }
        days -= len;
        y += 1;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let ml = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    while days >= ml[(m - 1) as usize] {
        days -= ml[(m - 1) as usize];
        m += 1;
    }
    format!(
        "{y:04}-{m:02}-{:02}T{:02}:{:02}:{:02}Z",
        days + 1,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}
