//! QR codes for login URLs, a port of Go's `util/qrcodes`
//! (`util/qrcodes/{format,qrcodes,qrcodes_linux,qrcodes_notlinux}.go`).
//!
//! The encoder is the `qrcode` crate at Go's recovery level (medium). It picks the same code size as
//! Go's encoder; for some inputs it picks another mask pattern, which a scanner undoes.

use std::io::Write as _;

use base64::Engine as _;
use qrcode::{Color, EcLevel, QrCode};

/// The blank modules Go draws on each side of a code.
const QUIET_ZONE: usize = 4;

/// The least width and height, in pixels, of [`png_data_url`]'s image (Go
/// `cmd/tailscale/cli/up.go:795`).
const PNG_SIZE: usize = 128;

/// The formats `--qr-format` takes (Go `util/qrcodes/format.go`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    /// Only ASCII characters.
    Ascii,
    /// Full block characters.
    Large,
    /// Full and half block characters.
    Small,
}

/// The text Go's `qrcodes.Fprintln` writes to stderr for `content`, its final newline included, or
/// the error it returns. `format` is the raw `--qr-format` value: Go checks it only here, so a bad
/// one costs the QR code and not the login.
pub fn stderr_text(format: &str, content: &str) -> Result<String, String> {
    let modules = encode(content).map_err(|e| format!("QR code error: {e}"))?;
    let format = match format {
        "auto" => detect_format().map_err(|e| format!("QR code error: {e}"))?,
        "ascii" => Format::Ascii,
        "large" => Format::Large,
        "small" => Format::Small,
        other => return Err(format!("unknown QR code format: {other:?}")),
    };
    Ok(match format {
        Format::Ascii => large(&modules).replace('█', "#"),
        Format::Large => large(&modules),
        Format::Small => small(&modules),
    } + "\n")
}

/// `content` as a PNG `data:` URL, the `QR` field of `up --json` (Go
/// `cmd/tailscale/cli/up.go:794-799`). `None` when it is too long for a QR code.
pub fn png_data_url(content: &str) -> Option<String> {
    let png = png(&encode(content).ok()?).ok()?;
    Some(format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(png)
    ))
}

/// The rows of the code, quiet zone included; `true` is a dark module.
fn encode(content: &str) -> Result<Vec<Vec<bool>>, String> {
    let code = QrCode::with_error_correction_level(content, EcLevel::M)
        // The one failure a string can cause, in Go's words.
        .map_err(|_| "content too long to encode".to_string())?;
    let size = code.width() + 2 * QUIET_ZONE;
    let mut rows = vec![vec![false; size]; size];
    for (y, row) in code.to_colors().chunks(code.width()).enumerate() {
        for (x, module) in row.iter().enumerate() {
            rows[y + QUIET_ZONE][x + QUIET_ZONE] = *module == Color::Dark;
        }
    }
    Ok(rows)
}

/// go-qrcode's `ToString(false)`: two characters per module, light modules drawn.
fn large(rows: &[Vec<bool>]) -> String {
    let mut out = String::new();
    for row in rows {
        out.extend(row.iter().map(|dark| if *dark { "  " } else { "██" }));
        out.push('\n');
    }
    out
}

/// go-qrcode's `ToSmallString(false)`: two rows per line, light modules drawn.
fn small(rows: &[Vec<bool>]) -> String {
    let mut out = String::new();
    for pair in rows.chunks(2) {
        for (x, top) in pair[0].iter().enumerate() {
            // The row below the last one of an odd number counts as dark.
            let bottom = pair.get(1).is_none_or(|row| row[x]);
            out.push(match (*top, bottom) {
                (true, true) => ' ',
                (false, false) => '█',
                (true, false) => '▄',
                (false, true) => '▀',
            });
        }
        out.push('\n');
    }
    out
}

/// go-qrcode's image: one bit per pixel, white then black in the palette, each pixel taken from the
/// nearest module, and never smaller than one pixel per module.
fn png(rows: &[Vec<bool>]) -> std::io::Result<Vec<u8>> {
    let size = PNG_SIZE.max(rows.len());
    let mut pixels = Vec::new();
    for y in 0..size {
        let row = &rows[y * rows.len() / size];
        // Each line starts with its filter type: none.
        pixels.push(0);
        let mut line = vec![0u8; size.div_ceil(8)];
        for x in 0..size {
            if row[x * row.len() / size] {
                line[x / 8] |= 0x80 >> (x % 8);
            }
        }
        pixels.extend(line);
    }
    let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    zlib.write_all(&pixels)?;

    let side = (size as u32).to_be_bytes();
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    // Bit depth 1, colour type 3 (palette), then the only compression, filter and (no) interlace.
    chunk(
        &mut out,
        b"IHDR",
        &[&side[..], &side, &[1, 3, 0, 0, 0]].concat(),
    );
    chunk(&mut out, b"PLTE", &[255, 255, 255, 0, 0, 0]);
    chunk(&mut out, b"IDAT", &zlib.finish()?);
    chunk(&mut out, b"IEND", &[]);
    Ok(out)
}

/// Append one PNG chunk: length, type, data, and the CRC of the last two.
fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    let mut crc = flate2::Crc::new();
    crc.update(kind);
    crc.update(data);
    out.extend((data.len() as u32).to_be_bytes());
    out.extend(kind);
    out.extend(data);
    out.extend(crc.sum().to_be_bytes());
}

/// Go assumes that every terminal off Linux shows the block characters
/// (`util/qrcodes/qrcodes_notlinux.go`).
#[cfg(not(target_os = "linux"))]
fn detect_format() -> Result<Format, String> {
    Ok(Format::Small)
}

/// Go's Linux `detectFormat` (`util/qrcodes/qrcodes_linux.go:24-88`) for stderr: ASCII without a
/// UTF-8 locale or on a console that is not in Unicode mode, else what the console font can draw.
#[cfg(target_os = "linux")]
fn detect_format() -> Result<Format, String> {
    use std::io::IsTerminal as _;

    if !linux::utf8_locale()? {
        return Ok(Format::Ascii);
    }
    if !std::io::stderr().is_terminal() {
        return Ok(Format::Small);
    }
    match linux::console_is_unicode(libc::STDERR_FILENO)? {
        None => Ok(Format::Small),
        Some(false) => Ok(Format::Ascii),
        Some(true) => Ok(linux::format_for_font(&linux::console_font_chars(
            libc::STDERR_FILENO,
        )?)),
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::HashMap;
    use std::io::Error;

    use super::Format;

    /// Go `locale` and the check on it (`qrcodes_linux.go:32-41,90-122`): what the `locale` command
    /// prints wins over the environment, and a missing command is not an error.
    pub(super) fn utf8_locale() -> Result<bool, String> {
        let mut vars: HashMap<String, String> = ["LANG", "LC_CTYPE"]
            .map(|k| (k.to_string(), std::env::var(k).unwrap_or_default()))
            .into();
        match std::process::Command::new("locale").output() {
            Ok(out) if out.status.success() => {
                vars.extend(quoted_vars(&String::from_utf8_lossy(&out.stdout)));
            }
            Ok(out) => return Err(format!("QR: locale error: {}", out.status)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("QR: locale error: {e}")),
        }
        Ok(is_utf8(&vars))
    }

    pub(super) fn is_utf8(vars: &HashMap<String, String>) -> bool {
        ["LC_CTYPE", "LANG"]
            .iter()
            .any(|k| vars.get(*k).is_some_and(|v| v.ends_with(".UTF-8")))
    }

    /// The `KEY="value"` lines of `locale`. Go drops an unquoted value (`strconv.Unquote` fails).
    pub(super) fn quoted_vars(text: &str) -> impl Iterator<Item = (String, String)> {
        text.lines().filter_map(|line| {
            let (key, value) = line.split_once('=')?;
            let value = value.strip_prefix('"')?.strip_suffix('"')?;
            Some((key.to_string(), value.to_string()))
        })
    }

    /// Whether the console keyboard is in Unicode mode, `None` when `fd` is not a console
    /// (`qrcodes_linux.go:55-66,124-131`).
    pub(super) fn console_is_unicode(fd: i32) -> Result<Option<bool>, String> {
        const KDGKBMODE: u32 = 0x4b44;
        const K_UNICODE: libc::c_int = 0x03;
        let mut mode: libc::c_int = 0;
        // SAFETY: KDGKBMODE writes one int through the pointer, which outlives the call.
        if unsafe { libc::ioctl(fd, KDGKBMODE as _, &mut mode) } == 0 {
            return Ok(Some(mode == K_UNICODE));
        }
        let e = Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENOTTY) {
            return Ok(None);
        }
        Err(format!("keyboard mode error: {e}"))
    }

    /// The kernel's `struct unipair`.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct UniPair {
        unicode: u16,
        font_pos: u16,
    }

    /// The kernel's `struct unimapdesc`.
    #[repr(C)]
    struct UniMapDesc {
        count: u16,
        entries: *mut UniPair,
    }

    /// The characters the console font can draw (`qrcodes_linux.go:133-172`).
    pub(super) fn console_font_chars(fd: i32) -> Result<Vec<u16>, String> {
        const GIO_UNIMAP: u32 = 0x4b66;
        let mut desc = UniMapDesc {
            count: 0,
            entries: std::ptr::null_mut(),
        };
        // First ask how many entries there are: ENOMEM is the kernel's answer to a count of 0.
        // SAFETY: with a count of 0 the kernel writes only `desc.count`.
        if unsafe { libc::ioctl(fd, GIO_UNIMAP as _, &mut desc) } != 0 {
            let e = Error::last_os_error();
            if e.raw_os_error() != Some(libc::ENOMEM) {
                return Err(format!("unicode mapping error: {e}"));
            }
        }
        let mut entries = vec![UniPair::default(); usize::from(desc.count)];
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        desc.entries = entries.as_mut_ptr();
        // SAFETY: `entries` holds `desc.count` pairs, and the kernel refuses to write more than that.
        if unsafe { libc::ioctl(fd, GIO_UNIMAP as _, &mut desc) } != 0 {
            let e = Error::last_os_error();
            return Err(format!("unicode mapping error: {e}"));
        }
        Ok(entries.iter().map(|e| e.unicode).collect())
    }

    /// `qrcodes_linux.go:68-86`, with `inverse` false as Go always passes it.
    pub(super) fn format_for_font(chars: &[u16]) -> Format {
        let has = |c: char| chars.contains(&(c as u16));
        if has('█') && !has('▄') {
            Format::Large
        } else {
            Format::Small
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn locale_output_follows_gos_parse() {
            let vars: HashMap<_, _> =
                quoted_vars("LANG=en_US.UTF-8\nLC_CTYPE=\"C.UTF-8\"\nLC_ALL=\n").collect();
            // Only the quoted value counts.
            assert_eq!(
                vars,
                HashMap::from([("LC_CTYPE".to_string(), "C.UTF-8".to_string())])
            );
            assert!(is_utf8(&vars));
            assert!(!is_utf8(&HashMap::from([(
                "LANG".to_string(),
                "C".to_string()
            )])));
        }

        #[test]
        fn the_console_font_decides_the_block_size() {
            assert_eq!(format_for_font(&['█' as u16]), Format::Large);
            assert_eq!(format_for_font(&['█' as u16, '▄' as u16]), Format::Small);
            assert_eq!(format_for_font(&[]), Format::Small);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use super::*;

    /// The `testdata` is what go-qrcode (the module Go v1.106.0 pins) prints for this URL.
    const URL: &str = "https://login.tailscale.com/a/abc123";
    const GO_SMALL: &str = include_str!("../tests/data/qr-small.txt");
    const GO_LARGE: &str = include_str!("../tests/data/qr-large.txt");

    #[test]
    fn text_formats_are_gos_byte_for_byte() {
        assert_eq!(stderr_text("small", URL).unwrap(), GO_SMALL);
        assert_eq!(stderr_text("large", URL).unwrap(), GO_LARGE);
        assert_eq!(
            stderr_text("ascii", URL).unwrap(),
            GO_LARGE.replace('█', "#")
        );
        #[cfg(not(target_os = "linux"))]
        assert_eq!(stderr_text("auto", URL).unwrap(), GO_SMALL);
    }

    #[test]
    fn errors_are_gos() {
        assert_eq!(
            stderr_text("huge", URL).unwrap_err(),
            r#"unknown QR code format: "huge""#
        );
        let long = "x".repeat(3000);
        assert_eq!(
            stderr_text("small", &long).unwrap_err(),
            "QR code error: content too long to encode"
        );
        assert_eq!(png_data_url(&long), None);
    }

    /// Decode the image and compare each pixel with the module Go would draw there.
    #[test]
    fn png_is_the_code_at_gos_size() {
        // The second URL needs more than 128 modules a side, so the image grows.
        for (content, side) in [(URL.to_string(), 128), ("a".repeat(1500), 0)] {
            let rows = encode(&content).unwrap();
            let side = if side == 0 { rows.len() } else { side };
            assert!(side >= 128, "{side}");
            let png = png(&rows).unwrap();

            let (mut at, mut chunks) = (8, Vec::new());
            while at < png.len() {
                let len = u32::from_be_bytes(png[at..at + 4].try_into().unwrap()) as usize;
                chunks.push((&png[at + 4..at + 8], &png[at + 8..at + 8 + len]));
                at += 12 + len;
            }
            assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
            assert_eq!(chunks[0].0, b"IHDR");
            assert_eq!(chunks[0].1[..4], (side as u32).to_be_bytes());
            assert_eq!(chunks[1], (&b"PLTE"[..], &[255, 255, 255, 0, 0, 0][..]));
            assert_eq!(chunks[2].0, b"IDAT");
            assert_eq!(chunks[3], (&b"IEND"[..], &[][..]));

            let mut pixels = Vec::new();
            flate2::read::ZlibDecoder::new(chunks[2].1)
                .read_to_end(&mut pixels)
                .unwrap();
            let stride = side.div_ceil(8) + 1;
            assert_eq!(pixels.len(), stride * side);
            for y in 0..side {
                for x in 0..side {
                    let dark = pixels[y * stride + 1 + x / 8] & (0x80 >> (x % 8)) != 0;
                    // Go maps with a float ratio (go-qrcode `Image`).
                    let ratio = rows.len() as f64 / side as f64;
                    let module = |p: usize| (p as f64 * ratio) as usize;
                    assert_eq!(dark, rows[module(y)][module(x)], "pixel {x},{y}");
                }
            }
        }
    }
}
