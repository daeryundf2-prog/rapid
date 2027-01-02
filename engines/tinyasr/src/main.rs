use std::env;
use std::error::Error;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use tinyasr::{Models, SAMPLE_RATE, Transcription, Word};

const BEAM: usize = 4;
const THREADS: usize = 4;
const REVISION: &str = include_str!("../REVISION");
const CHUNK: usize = SAMPLE_RATE as usize;
const SAMPLE_BYTES: usize = size_of::<f32>();

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("rapid-tinyasr: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let mut args = env::args_os().skip(1);
    let mut output = io::stdout().lock();
    match (args.next(), args.next(), args.next()) {
        (Some(arg), None, None) if arg == "--version" => {
            writeln!(
                output,
                "rapid-tinyasr {} (tinyasr API {}, {})",
                env!("CARGO_PKG_VERSION"),
                tinyasr::version(),
                REVISION.trim_end()
            )?;
        }
        (Some(model), Some(vad), None) => {
            let mut models = Models::load_file(PathBuf::from(model), PathBuf::from(vad))?;
            let available = std::thread::available_parallelism().map_or(1, usize::from);
            models.set_threads(available.min(THREADS));
            transcribe(&models, &mut io::stdin().lock(), &mut output)?;
        }
        _ => return Err("usage: rapid-tinyasr <uncompressed-ko.tzf> <uncompressed-vad.onnx>".into()),
    }
    output.flush()?;
    Ok(())
}

// Fill the same-size PCM chunks regardless of the operating system's pipe read boundaries.
fn read_pcm(input: &mut impl Read, bytes: &mut [u8], samples: &mut [f32]) -> io::Result<usize> {
    let mut len = 0;
    while len < bytes.len() {
        match input.read(&mut bytes[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    if len % SAMPLE_BYTES != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated f32le sample",
        ));
    }
    for (sample, raw) in samples.iter_mut().zip(bytes[..len].chunks_exact(SAMPLE_BYTES)) {
        *sample = f32::from_le_bytes(raw.try_into().unwrap());
        if !sample.is_finite() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "non-finite f32le sample",
            ));
        }
    }
    Ok(len / SAMPLE_BYTES)
}

fn transcribe(
    models: &Models,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    let mut beam = Transcription::new(models, "ko", BEAM)?;
    let mut greedy = Transcription::new(models, "ko", 1)?;
    let mut bytes = [0; CHUNK * SAMPLE_BYTES];
    let mut samples = [0.0; CHUNK];
    let mut total_samples = 0u64;
    let mut last_end = 0.0;
    loop {
        let n = read_pcm(input, &mut bytes, &mut samples)?;
        total_samples += n as u64;
        let duration = total_samples as f64 / f64::from(SAMPLE_RATE);
        beam.push(&samples[..n]);
        greedy.push(&samples[..n]);
        let eof = n < CHUNK;
        if eof {
            beam.finish();
            greedy.finish();
        }
        // Only compare groups emitted in this drain. If boundaries diverge, do not queue
        // either pass's history: a group without a corroborating peer is uncertain too.
        let mut beam_pieces = beam.by_ref().fuse();
        let mut greedy_pieces = greedy.by_ref().fuse();
        loop {
            match (beam_pieces.next(), greedy_pieces.next()) {
                (Some(words), reference) => {
                    if let (Some(first), Some(last)) = (words.first(), words.last()) {
                        let start = f64::from(first.start).min(duration).max(last_end);
                        let end = f64::from(last.end).min(duration).max(start);
                        let low = !reference.as_deref().is_some_and(|other| agree(&words, other));
                        write_group(output, start, end, &words, low)?;
                        last_end = end;
                    }
                }
                (None, Some(_)) => continue,
                (None, None) => break,
            }
        }
        if eof {
            return Ok(());
        }
    }
}

// Agreement is not a probability: both decoders may confidently make the same mistake.
fn agree(words: &[Word], other: &[Word]) -> bool {
    words.len() == other.len()
        && words.iter().zip(other).all(|(a, b)| {
            a.text == b.text && a.join == b.join && a.start < b.end && b.start < a.end
        })
}

fn write_group(
    output: &mut impl Write,
    start: f64,
    end: f64,
    words: &[Word],
    low: bool,
) -> io::Result<()> {
    write!(output, "{{\"start\":{start},\"end\":{end},\"text\":\"")?;
    for (i, word) in words.iter().enumerate() {
        if i != 0 && !word.join {
            output.write_all(b" ")?;
        }
        write_json_string_body(output, &word.text)?;
    }
    writeln!(output, "\",\"low_confidence\":{low}}}")
}

fn write_json_string_body(output: &mut impl Write, text: &str) -> io::Result<()> {
    let mut from = 0;
    for (i, c) in text.char_indices() {
        if !matches!(c, '"' | '\\' | '\0'..='\u{1f}') {
            continue;
        }
        output.write_all(&text.as_bytes()[from..i])?;
        match c {
            '"' => output.write_all(br#"\""#)?,
            '\\' => output.write_all(br"\\")?,
            _ => write!(output, "\\u{:04x}", u32::from(c))?,
        }
        from = i + 1; // All JSON escapes above replace single-byte ASCII characters.
    }
    output.write_all(&text.as_bytes()[from..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcm_short_read_and_truncated_tail() {
        struct ByteAtATime<'a>(&'a [u8]);
        impl Read for ByteAtATime<'_> {
            fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
                self.0.read(&mut dst[..1])
            }
        }

        let mut samples = [0.0; 2];
        let mut bytes = [0; 8];
        let input = (-0.5f32).to_le_bytes();
        assert_eq!(
            read_pcm(&mut ByteAtATime(&input), &mut bytes, &mut samples).unwrap(),
            1,
        );
        assert_eq!(samples[0], -0.5);
        assert_eq!(
            read_pcm(&mut ByteAtATime(&input[..3]), &mut bytes, &mut samples)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData,
        );
    }

    fn word(text: &str, start: f32, end: f32, join: bool) -> Word {
        Word {
            text: text.into(),
            start,
            end,
            join,
        }
    }

    #[test]
    fn disagreement_includes_boundary_shifts_and_split_groups() {
        let beam = [word("안녕", 0.0, 0.5, false), word("하세요", 0.5, 1.0, true)];
        assert!(agree(
            &beam,
            &[word("안녕", 0.1, 0.6, false), word("하세요", 0.6, 1.0, true)],
        ));
        assert!(!agree(
            &beam,
            &[word("안녕", 4.0, 4.5, false), word("하세요", 4.5, 5.0, true)],
        ));
        assert!(!agree(&beam, &[word("안녕하세요", 0.0, 1.0, false)]));
    }

    #[test]
    fn json_line_preserves_korean_join_and_escapes_controls() {
        let words = [
            word("안\"녕", 0.0, 0.5, false),
            word("하세요\n\\", 0.5, 1.0, true),
            word("한글", 1.0, 2.0, false),
        ];
        let mut out = Vec::new();
        write_group(&mut out, 0.0, 2.0, &words, true).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "{\"start\":0,\"end\":2,\"text\":\"안\\\"녕하세요\\u000a\\\\ 한글\",\"low_confidence\":true}\n",
        );
    }
}
