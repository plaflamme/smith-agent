use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use age::{
    Encryptor,
    armor::{ArmoredWriter, Format},
    pq,
    scrypt::Recipient as ScryptRecipient,
};
use bip39::Language;
use printpdf::{
    BuiltinFont, Color, Line, LinePoint, Mm, Op, PaintMode, PdfDocument, PdfFontHandle, PdfPage,
    PdfSaveOptions, Point, Polygon, PolygonRing, Pt, Rgb, TextItem, WindingOrder,
};
use qrcode::{EcLevel, QrCode};
use sha2::{Digest, Sha256};
use smith_core::secrecy::ExposeSecret;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Number of BIP-39 English words in a generated passphrase (~110 bits of entropy).
const PASSPHRASE_WORDS: usize = 10;

/// US Letter page dimensions in millimeters (`8.5in x 11in`).
const PAGE_WIDTH_MM: f32 = 215.9;
const PAGE_HEIGHT_MM: f32 = 279.4;
const MARGIN_X_MM: f32 = 12.7; // 0.5in
const MARGIN_TOP_MM: f32 = 10.2; // 0.4in
const CONTENT_WIDTH_MM: f32 = PAGE_WIDTH_MM - 2.0 * MARGIN_X_MM;

/// Generated artifacts for a single paper PQ age key backup.
pub struct PaperKeyBundle {
    /// File contents for `<key-name>.pub` (`<public_key>\n`).
    pub public_key_file: String,
    /// Hex SHA-256 checksum of `public_key_file`.
    pub public_key_sha256: String,
    /// ASCII-armored passphrase-encrypted private key (`<key-name>.age`).
    pub armored_private_key: String,
    /// Hex SHA-256 checksum of `armored_private_key`.
    pub private_key_sha256: String,
    /// Single-page US Letter PDF bytes (`<key-name>.pdf`).
    pub pdf_bytes: Vec<u8>,
}

/// Generates a 10-word dash-separated BIP-39 English passphrase matching
/// `age`/`rage` defaults.
///
/// # Errors
///
/// Returns an error if the OS RNG fails.
pub fn generate_passphrase() -> Result<Zeroizing<String>, String> {
    let words = Language::English.word_list();
    let mut out = Zeroizing::new(String::with_capacity(PASSPHRASE_WORDS * 8));
    let mut buf = [0u8; 2];
    for i in 0..PASSPHRASE_WORDS {
        getrandom::fill(&mut buf).map_err(|err| format!("RNG failed: {err}"))?;
        // 2048 == 2^11, so masking to 11 bits is strictly uniform with no modulo bias.
        let idx = usize::from(u16::from_be_bytes(buf) & 0x07FF);
        if i > 0 {
            out.push('-');
        }
        out.push_str(words[idx]);
    }
    buf.copy_from_slice(&[0u8; 2]);
    Ok(out)
}

/// Generates a PQ age key pair (`age-keygen -pq=true`), encrypts it with
/// `passphrase` (scrypt work factor 18, ASCII-armored), and renders the
/// single-page US Letter backup PDF matching `backup.html`.
///
/// Never embeds `passphrase` or the plaintext secret key in the PDF or
/// returned strings.
///
/// # Errors
///
/// Returns an error if encryption, QR encoding, or PDF rendering fails.
pub fn generate_paper_key_bundle(
    passphrase: &str,
    generated_passphrase: bool,
) -> Result<PaperKeyBundle, String> {
    let identity = pq::Identity::generate();
    let recipient = identity.to_public();
    let public_key = recipient.to_string();
    let public_key_file = format!("{public_key}\n");
    let public_key_sha256 = sha256_hex(public_key_file.as_bytes());

    let secret_str = identity.to_string();
    // Encrypt only the secret key line so the armored payload matches age-keygen
    // output (~422 bytes) and fits inside a single scannable QR code.
    let plaintext = Zeroizing::new(format!("{}\n", secret_str.expose_secret()));

    let armored_bytes = encrypt_armored_with_passphrase(plaintext.as_bytes(), passphrase)?;
    let armored_private_key = String::from_utf8(armored_bytes)
        .map_err(|err| format!("armored ciphertext is not valid UTF-8: {err}"))?;
    let private_key_sha256 = sha256_hex(armored_private_key.as_bytes());

    let pdf_bytes = render_backup_pdf(
        &public_key,
        &public_key_sha256,
        &armored_private_key,
        &private_key_sha256,
        generated_passphrase,
    )?;

    Ok(PaperKeyBundle {
        public_key_file,
        public_key_sha256,
        armored_private_key,
        private_key_sha256,
        pdf_bytes,
    })
}

fn encrypt_armored_with_passphrase(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>, String> {
    let recipient = ScryptRecipient::new(passphrase.to_owned().into());
    let encryptor = Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
        .map_err(|err| format!("failed to initialize age encryptor: {err}"))?;

    let mut out = Vec::new();
    let armor = ArmoredWriter::wrap_output(&mut out, Format::AsciiArmor)
        .map_err(|err| format!("failed to initialize ASCII armor writer: {err}"))?;
    let mut writer = encryptor
        .wrap_output(armor)
        .map_err(|err| format!("failed to wrap age encryption output: {err}"))?;
    writer
        .write_all(plaintext)
        .map_err(|err| format!("failed to encrypt paper key: {err}"))?;
    let armor = writer
        .finish()
        .map_err(|err| format!("failed to finalize age encryption: {err}"))?;
    armor
        .finish()
        .map_err(|err| format!("failed to finalize ASCII armor: {err}"))?;
    Ok(out)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn wrap_chars(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::with_capacity(width);
    for ch in text.chars() {
        if current.len() >= width {
            lines.push(std::mem::take(&mut current));
        }
        current.push(ch);
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

fn draw_box(ops: &mut Vec<Op>, x: f32, y_top: f32, w: f32, h: f32, fill: Rgb, border: Rgb) {
    let y_bot = y_top - h;
    let points = vec![
        LinePoint {
            p: Point::new(Mm(x), Mm(y_bot)),
            bezier: false,
        },
        LinePoint {
            p: Point::new(Mm(x + w), Mm(y_bot)),
            bezier: false,
        },
        LinePoint {
            p: Point::new(Mm(x + w), Mm(y_top)),
            bezier: false,
        },
        LinePoint {
            p: Point::new(Mm(x), Mm(y_top)),
            bezier: false,
        },
    ];
    let polygon = Polygon {
        rings: vec![PolygonRing { points }],
        mode: PaintMode::FillStroke,
        winding_order: WindingOrder::NonZero,
    };
    ops.push(Op::SetFillColor {
        col: Color::Rgb(fill),
    });
    ops.push(Op::SetOutlineColor {
        col: Color::Rgb(border),
    });
    ops.push(Op::SetOutlineThickness { pt: Pt(0.6) });
    ops.push(Op::DrawPolygon { polygon });
}

fn draw_hline(ops: &mut Vec<Op>, x: f32, y: f32, w: f32, color: Rgb, thickness: f32) {
    let line = Line {
        points: vec![
            LinePoint {
                p: Point::new(Mm(x), Mm(y)),
                bezier: false,
            },
            LinePoint {
                p: Point::new(Mm(x + w), Mm(y)),
                bezier: false,
            },
        ],
        is_closed: false,
    };
    ops.push(Op::SetOutlineColor {
        col: Color::Rgb(color),
    });
    ops.push(Op::SetOutlineThickness { pt: Pt(thickness) });
    ops.push(Op::DrawLine { line });
}

fn draw_text(
    ops: &mut Vec<Op>,
    font: BuiltinFont,
    size: f32,
    x: f32,
    y: f32,
    color: Rgb,
    text: &str,
) {
    ops.push(Op::SetFillColor {
        col: Color::Rgb(color),
    });
    ops.push(Op::StartTextSection);
    ops.push(Op::SetFont {
        font: PdfFontHandle::Builtin(font),
        size: Pt(size),
    });
    ops.push(Op::SetTextCursor {
        pos: Point::new(Mm(x), Mm(y)),
    });
    ops.push(Op::ShowText {
        items: vec![TextItem::Text(text.to_owned())],
    });
    ops.push(Op::EndTextSection);
}

fn draw_qr_code(
    ops: &mut Vec<Op>,
    data: &str,
    x: f32,
    y_top: f32,
    size_mm: f32,
) -> Result<(), String> {
    let code = QrCode::with_error_correction_level(data.as_bytes(), EcLevel::L)
        .map_err(|err| format!("failed to encode QR code: {err}"))?;
    let width = code.width();
    let quiet = 2usize;
    let total_modules = width + 2 * quiet;
    #[allow(clippy::cast_precision_loss)]
    let module_mm = size_mm / (total_modules as f32);

    // White background quiet zone.
    draw_box(
        ops,
        x,
        y_top,
        size_mm,
        size_mm,
        Rgb::new(1.0, 1.0, 1.0, None),
        Rgb::new(0.8, 0.8, 0.8, None),
    );

    ops.push(Op::SetFillColor {
        col: Color::Rgb(Rgb::new(0.0, 0.0, 0.0, None)),
    });
    ops.push(Op::SetOutlineThickness { pt: Pt(0.0) });
    for row in 0..width {
        for col in 0..width {
            if code[(col, row)] == qrcode::Color::Dark {
                #[allow(clippy::cast_precision_loss)]
                let mx = x + ((col + quiet) as f32) * module_mm;
                #[allow(clippy::cast_precision_loss)]
                let my_bot = y_top - ((row + quiet + 1) as f32) * module_mm;
                let points = vec![
                    LinePoint {
                        p: Point::new(Mm(mx), Mm(my_bot)),
                        bezier: false,
                    },
                    LinePoint {
                        p: Point::new(Mm(mx + module_mm), Mm(my_bot)),
                        bezier: false,
                    },
                    LinePoint {
                        p: Point::new(Mm(mx + module_mm), Mm(my_bot + module_mm)),
                        bezier: false,
                    },
                    LinePoint {
                        p: Point::new(Mm(mx), Mm(my_bot + module_mm)),
                        bezier: false,
                    },
                ];
                let polygon = Polygon {
                    rings: vec![PolygonRing { points }],
                    mode: PaintMode::Fill,
                    winding_order: WindingOrder::NonZero,
                };
                ops.push(Op::DrawPolygon { polygon });
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn render_backup_pdf(
    public_key: &str,
    public_key_sha256: &str,
    armored_private_key: &str,
    private_key_sha256: &str,
    generated_passphrase: bool,
) -> Result<Vec<u8>, String> {
    let mut ops = Vec::new();
    let font_reg = BuiltinFont::Helvetica;
    let font_bold = BuiltinFont::HelveticaBold;
    let font_mono = BuiltinFont::Courier;

    let black = Rgb::new(0.07, 0.07, 0.07, None);
    let dark_gray = Rgb::new(0.22, 0.22, 0.22, None);
    let red = Rgb::new(0.725, 0.11, 0.11, None);
    let box_bg = Rgb::new(0.96, 0.96, 0.96, None);
    let box_border = Rgb::new(0.8, 0.8, 0.8, None);

    let mut y = PAGE_HEIGHT_MM - MARGIN_TOP_MM - 6.0;

    // Header
    draw_text(
        &mut ops,
        font_bold,
        14.0,
        MARGIN_X_MM + 44.0,
        y,
        red.clone(),
        "Age Private Key — DO NOT SHARE",
    );
    y -= 2.5;
    draw_hline(&mut ops, MARGIN_X_MM, y, CONTENT_WIDTH_MM, red, 1.5);
    y -= 5.5;

    // Introduction
    draw_text(
        &mut ops,
        font_bold,
        9.0,
        MARGIN_X_MM,
        y,
        dark_gray.clone(),
        "Introduction",
    );
    y -= 4.0;
    draw_text(
        &mut ops,
        font_reg,
        8.5,
        MARGIN_X_MM,
        y,
        black.clone(),
        "This is the paper version of an age (https://age-encryption.org) post-quantum private key. It is encrypted",
    );
    y -= 3.6;
    draw_text(
        &mut ops,
        font_reg,
        8.5,
        MARGIN_X_MM,
        y,
        black.clone(),
        "using a passphrase written below. Install age and follow the recovery steps below to restore it.",
    );
    y -= 6.0;

    // Public Key block
    draw_text(
        &mut ops,
        font_bold,
        9.0,
        MARGIN_X_MM,
        y,
        dark_gray.clone(),
        "Public Key",
    );
    y -= 2.0;
    let pk_lines = wrap_chars(public_key, 108);
    #[allow(clippy::cast_precision_loss)]
    let pk_box_h = (pk_lines.len() as f32) * 2.75 + 3.5;
    draw_box(
        &mut ops,
        MARGIN_X_MM,
        y,
        CONTENT_WIDTH_MM,
        pk_box_h,
        box_bg.clone(),
        box_border.clone(),
    );
    let mut ly = y - 3.3;
    for line in &pk_lines {
        draw_text(
            &mut ops,
            font_mono,
            6.4,
            MARGIN_X_MM + 2.0,
            ly,
            black.clone(),
            line,
        );
        ly -= 2.75;
    }
    y -= pk_box_h + 4.0;

    // Public Key SHA-256
    draw_text(
        &mut ops,
        font_bold,
        8.5,
        MARGIN_X_MM,
        y,
        dark_gray.clone(),
        "SHA-256 Checksum",
    );
    y -= 1.8;
    draw_box(
        &mut ops,
        MARGIN_X_MM,
        y,
        CONTENT_WIDTH_MM,
        5.8,
        box_bg.clone(),
        box_border.clone(),
    );
    draw_text(
        &mut ops,
        font_mono,
        7.8,
        MARGIN_X_MM + 2.0,
        y - 4.0,
        black.clone(),
        public_key_sha256,
    );
    y -= 10.0;

    // Armored encrypted private key block
    draw_text(
        &mut ops,
        font_bold,
        9.0,
        MARGIN_X_MM,
        y,
        dark_gray.clone(),
        "Private Key (encrypted)",
    );
    y -= 2.0;
    let sk_lines: Vec<&str> = armored_private_key.lines().collect();
    #[allow(clippy::cast_precision_loss)]
    let sk_box_h = (sk_lines.len() as f32) * 3.1 + 3.5;
    draw_box(
        &mut ops,
        MARGIN_X_MM,
        y,
        CONTENT_WIDTH_MM,
        sk_box_h,
        box_bg.clone(),
        box_border.clone(),
    );
    let mut ly = y - 3.8;
    for line in &sk_lines {
        draw_text(
            &mut ops,
            font_mono,
            7.6,
            MARGIN_X_MM + 2.0,
            ly,
            black.clone(),
            line,
        );
        ly -= 3.1;
    }
    y -= sk_box_h + 4.0;

    // Private Key SHA-256
    draw_text(
        &mut ops,
        font_bold,
        8.5,
        MARGIN_X_MM,
        y,
        dark_gray.clone(),
        "SHA-256 Checksum",
    );
    y -= 1.8;
    draw_box(
        &mut ops,
        MARGIN_X_MM,
        y,
        CONTENT_WIDTH_MM,
        5.8,
        box_bg.clone(),
        box_border.clone(),
    );
    draw_text(
        &mut ops,
        font_mono,
        7.8,
        MARGIN_X_MM + 2.0,
        y - 4.0,
        black.clone(),
        private_key_sha256,
    );
    y -= 11.0;

    // Two-column QR + Recovery Steps
    let qr_size_mm = 70.0;
    draw_text(
        &mut ops,
        font_bold,
        8.5,
        MARGIN_X_MM,
        y,
        dark_gray.clone(),
        "Private Key (encrypted) QR Code",
    );
    draw_qr_code(
        &mut ops,
        armored_private_key,
        MARGIN_X_MM,
        y - 2.0,
        qr_size_mm,
    )?;

    let rx = MARGIN_X_MM + qr_size_mm + 6.0;
    let mut ry = y;
    draw_text(
        &mut ops,
        font_bold,
        9.0,
        rx,
        ry,
        dark_gray.clone(),
        "Recovery Steps",
    );
    ry -= 5.0;
    let steps = [
        "1. Scan the QR code or transcribe the armored private",
        "   key text above and save it to key.sk.txt.age.",
        "2. Verify its checksum against the value above:",
        "   sha256sum key.sk.txt.age",
        "3. Decrypt the private key using the passphrase below:",
        "   age --decrypt -o key.sk.txt key.sk.txt.age",
        "4. Regenerate the public key:",
        "   age-keygen -y key.sk.txt > key.pk.txt",
        "5. Verify its checksum against the value above:",
        "   sha256sum key.pk.txt",
        "",
        "At this point, the age private key is in key.sk.txt",
        "and the public key is in key.pk.txt.",
    ];
    for step in steps {
        let is_cmd = step.starts_with("   sha256sum") || step.starts_with("   age");
        let font = if is_cmd { font_mono } else { font_reg };
        let size = if is_cmd { 7.6 } else { 8.3 };
        draw_text(&mut ops, font, size, rx, ry, dark_gray.clone(), step);
        ry -= 4.3;
    }

    y -= qr_size_mm + 10.0;

    // Blank passphrase write-in box
    let passphrase_label = if generated_passphrase {
        "Passphrase (dash-separated lowercase words, i.e.: word1-word2-word3-...):"
    } else {
        "Passphrase:"
    };
    draw_text(
        &mut ops,
        font_bold,
        8.5,
        MARGIN_X_MM,
        y,
        dark_gray,
        passphrase_label,
    );
    y -= 2.0;
    draw_box(
        &mut ops,
        MARGIN_X_MM,
        y,
        CONTENT_WIDTH_MM,
        12.0,
        box_bg,
        box_border,
    );

    let mut doc = PdfDocument::new("Age Key Offline Backup");
    let page = PdfPage::new(Mm(PAGE_WIDTH_MM), Mm(PAGE_HEIGHT_MM), ops);
    doc.with_pages(vec![page]);
    let mut warnings = Vec::new();
    Ok(doc.save(&PdfSaveOptions::default(), &mut warnings))
}

fn check_not_exists(path: &Path, force: bool) -> Result<(), String> {
    if !force && path.exists() {
        return Err(format!(
            "refusing to overwrite existing file '{}'; re-run with --force",
            path.display()
        ));
    }
    Ok(())
}

fn write_file(path: &Path, contents: &[u8], force: bool) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    let mut file = opts
        .open(path)
        .map_err(|err| format!("failed to open '{}' for writing: {err}", path.display()))?;
    file.write_all(contents)
        .map_err(|err| format!("failed to write '{}': {err}", path.display()))
}

/// Executes `smithctl age paper-key <key-name> [--force]`.
///
/// Always writes `<key-name>.pdf`, `<key-name>.pub`, and `<key-name>.age`.
/// Prints the passphrase to stdout only if it was auto-generated.
///
/// # Errors
///
/// Returns an error if any output file already exists (without `--force`),
/// TTY prompting fails, passphrase confirmation mismatches, key generation or
/// PDF rendering fails, or writing outputs fails.
pub fn run_paper_key(key_name: &str, force: bool) -> Result<(), String> {
    if key_name.trim().is_empty() {
        return Err("key name cannot be empty".into());
    }

    let pdf_path = PathBuf::from(format!("{key_name}.pdf"));
    let pub_path = PathBuf::from(format!("{key_name}.pub"));
    let age_path = PathBuf::from(format!("{key_name}.age"));

    check_not_exists(&pdf_path, force)?;
    check_not_exists(&pub_path, force)?;
    check_not_exists(&age_path, force)?;

    let first = crate::tty::prompt_optional_secret("Passphrase (leave empty to auto-generate): ")?;
    let (passphrase, generated) = if first.is_empty() {
        (generate_passphrase()?, true)
    } else {
        let confirm = crate::tty::prompt_optional_secret("Confirm passphrase: ")?;
        if !bool::from(first.as_bytes().ct_eq(confirm.as_bytes())) {
            return Err("passphrases do not match".into());
        }
        (first, false)
    };

    let bundle = generate_paper_key_bundle(&passphrase, generated)?;

    if let Some(parent) = pdf_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "failed to create output directory '{}': {err}",
                parent.display()
            )
        })?;
    }

    write_file(&pub_path, bundle.public_key_file.as_bytes(), force)?;
    write_file(&age_path, bundle.armored_private_key.as_bytes(), force)?;
    write_file(&pdf_path, &bundle.pdf_bytes, force)?;

    println!("Wrote public key: {}", pub_path.display());
    println!("Wrote encrypted private key: {}", age_path.display());
    println!("Wrote paper backup PDF: {}", pdf_path.display());
    println!("Public key SHA-256: {}", bundle.public_key_sha256);
    println!("Encrypted key SHA-256: {}", bundle.private_key_sha256);
    if generated {
        println!("\nGenerated passphrase (write this on the printed PDF):");
        println!("{}", passphrase.as_str());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use age::{Decryptor, armor::ArmoredReader};

    use super::*;

    #[test]
    fn generate_passphrase_produces_10_bip39_words() {
        let phrase = generate_passphrase().unwrap();
        let parts: Vec<&str> = phrase.split('-').collect();
        assert_eq!(parts.len(), PASSPHRASE_WORDS);
        let wordlist = Language::English.word_list();
        for part in parts {
            assert!(
                wordlist.contains(&part),
                "word '{part}' is not in BIP-39 English wordlist"
            );
        }
    }

    #[test]
    fn generate_paper_key_bundle_round_trips_and_omits_secrets_from_pdf() {
        let passphrase = "correct-horse-battery-staple-test-phrase";
        let bundle = generate_paper_key_bundle(passphrase, true).unwrap();

        let public_key = bundle.public_key_file.trim_end();
        assert!(public_key.starts_with("age1pq1"));
        assert_eq!(bundle.public_key_file, format!("{public_key}\n"));
        assert_eq!(
            bundle.public_key_sha256,
            sha256_hex(bundle.public_key_file.as_bytes())
        );
        assert!(
            bundle
                .armored_private_key
                .starts_with("-----BEGIN AGE ENCRYPTED FILE-----")
        );
        assert_eq!(
            bundle.private_key_sha256,
            sha256_hex(bundle.armored_private_key.as_bytes())
        );

        // Decrypt armored output with passphrase and verify PQ identity matches recipient.
        let armored = ArmoredReader::new(bundle.armored_private_key.as_bytes());
        let decryptor = Decryptor::new(armored).unwrap();
        let scrypt_id = age::scrypt::Identity::new(passphrase.to_owned().into());
        let mut reader = decryptor
            .decrypt(std::iter::once(&scrypt_id as &dyn age::Identity))
            .unwrap();
        let mut plaintext = String::new();
        reader.read_to_string(&mut plaintext).unwrap();

        let sk_line = plaintext
            .lines()
            .find(|l| l.starts_with("AGE-SECRET-KEY-PQ-1"))
            .expect("decrypted file must contain PQ secret key");
        let parsed_id: pq::Identity = sk_line.parse().unwrap();
        assert_eq!(parsed_id.to_public().to_string(), public_key);

        // Verify PDF header and ensure neither passphrase nor plaintext secret key appears.
        assert!(bundle.pdf_bytes.starts_with(b"%PDF-"));
        assert!(
            !bundle
                .pdf_bytes
                .windows(passphrase.len())
                .any(|w| w == passphrase.as_bytes())
        );
        assert!(
            !bundle
                .pdf_bytes
                .windows(19)
                .any(|w| w == b"AGE-SECRET-KEY-PQ-1")
        );
    }
}
