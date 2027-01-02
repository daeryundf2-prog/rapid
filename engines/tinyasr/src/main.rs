use std::collections::VecDeque;
use std::env;
use std::error::Error;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use tinyasr::{Models, SAMPLE_RATE, Transcription, Vad, VadState, Word};

const BEAM: usize = 4;
const THREADS: usize = 4;
const REVISION: &str = include_str!("../REVISION");
const CHUNK: usize = SAMPLE_RATE as usize;
const SAMPLE_BYTES: usize = size_of::<f32>();
/// Samples the voice detector hears at a time.
const VAD_CHUNK: usize = 512;
/// Seconds of voice without a word that are told; shorter ones are breaths, fillers and the edges of words.
const MISSED: f64 = 1.5;
/// The detector and the words' times differ by this much at the edge of a word (s).
const EDGE: f64 = 0.3;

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
            let vad = PathBuf::from(vad);
            let mut models = Models::load_file(PathBuf::from(model), &vad)?;
            let voice = Voice::new(Vad::from_onnx(&std::fs::read(vad)?)?);
            let available = std::thread::available_parallelism().map_or(1, usize::from);
            models.set_threads(available.min(THREADS));
            transcribe(&models, voice, &mut io::stdin().lock(), &mut output)?;
        }
        _ => {
            return Err(
                "usage: rapid-tinyasr <uncompressed-ko.tzf> <uncompressed-vad.onnx>".into(),
            );
        }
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
    for (sample, raw) in samples
        .iter_mut()
        .zip(bytes[..len].chunks_exact(SAMPLE_BYTES))
    {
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

/// Where somebody speaks, by the voice detector alone. The recognizer can leave out a whole sentence without a sign;
/// voice without words is the only trace of it.
struct Voice {
    vad: Vad,
    state: VadState,
    rest: Vec<f32>,
    chunks: u64,
    speaking: bool,
    runs: VecDeque<(f64, f64)>,
}

impl Voice {
    fn new(vad: Vad) -> Self {
        Voice {
            vad,
            state: VadState::new(),
            rest: Vec::new(),
            chunks: 0,
            speaking: false,
            runs: VecDeque::new(),
        }
    }

    fn push(&mut self, samples: &[f32]) {
        self.rest.extend_from_slice(samples);
        let whole = self.rest.len() / VAD_CHUNK * VAD_CHUNK;
        for chunk in self.rest[..whole].chunks_exact(VAD_CHUNK) {
            let p = self.vad.chunk(&mut self.state, chunk);
            self.speaking = p > if self.speaking { 0.35 } else { 0.5 };
            let at = |chunks: u64| (chunks * VAD_CHUNK as u64) as f64 / f64::from(SAMPLE_RATE);
            let (start, end) = (at(self.chunks), at(self.chunks + 1));
            self.chunks += 1;
            if self.speaking {
                match self.runs.back_mut() {
                    Some(run) if run.1 == start => run.1 = end,
                    _ => self.runs.push_back((start, end)),
                }
            }
        }
        self.rest.drain(..whole);
    }
}

/// The voice between two words that end and start at `from` and `to`, when it is too long to be no word.
/// Forgets what lies before `to`.
fn missed(runs: &mut VecDeque<(f64, f64)>, from: f64, to: f64) -> Option<(f64, f64)> {
    let (mut voiced, mut found) = (0.0, None);
    while let Some(&(start, end)) = runs.front().filter(|run| run.0 < to) {
        let (first, last) = (start.max(from + EDGE), end.min(to - EDGE));
        if first < last {
            voiced += last - first;
            found = Some((found.map_or(first, |(first, _)| first), last));
        }
        if end > to {
            break;
        }
        runs.pop_front();
    }
    found.filter(|_| voiced >= MISSED)
}

fn transcribe(
    models: &Models,
    mut voice: Voice,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    let mut speech = Transcription::new(models, "ko", BEAM)?;
    let mut bytes = [0; CHUNK * SAMPLE_BYTES];
    let mut samples = [0.0; CHUNK];
    let mut total_samples = 0u64;
    let mut last_end = 0.0;
    loop {
        let n = read_pcm(input, &mut bytes, &mut samples)?;
        total_samples += n as u64;
        let duration = total_samples as f64 / f64::from(SAMPLE_RATE);
        speech.push(&samples[..n]);
        voice.push(&samples[..n]);
        let eof = n < CHUNK;
        if eof {
            speech.finish();
        }
        for words in speech.by_ref() {
            write_words(output, &words, &mut voice.runs, duration, &mut last_end)?;
        }
        if eof {
            if let Some((start, end)) = missed(&mut voice.runs, last_end, duration + EDGE) {
                write_group(output, start, end, &[])?;
            }
            return Ok(());
        }
    }
}

/// A line for the words, split where voice without a word lies between them: a line without text stands for it.
fn write_words(
    output: &mut impl Write,
    words: &[Word],
    runs: &mut VecDeque<(f64, f64)>,
    duration: f64,
    last_end: &mut f64,
) -> io::Result<()> {
    let (mut from, mut from_start) = (0, 0.0);
    for i in 0..words.len() {
        let start = f64::from(words[i].start).min(duration).max(*last_end);
        let gap = missed(runs, *last_end, start);
        if i == 0 || gap.is_some() {
            if i > 0 {
                write_group(output, from_start, *last_end, &words[from..i])?;
            }
            if let Some((start, end)) = gap {
                write_group(output, start, end, &[])?;
            }
            (from, from_start) = (i, start);
        }
        *last_end = f64::from(words[i].end).min(duration).max(start);
    }
    if !words.is_empty() {
        write_group(output, from_start, *last_end, &words[from..])?;
    }
    Ok(())
}

fn write_group(output: &mut impl Write, start: f64, end: f64, words: &[Word]) -> io::Result<()> {
    write!(output, "{{\"start\":{start},\"end\":{end},\"text\":\"")?;
    for (i, word) in words.iter().enumerate() {
        if i != 0 && !word.join {
            output.write_all(b" ")?;
        }
        write_json_string_body(output, &word.text)?;
    }
    writeln!(output, "\"}}")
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
    fn voice_without_words_gets_a_line_of_its_own() {
        let words = [
            word("앞", 0.0, 1.0, false),
            word("말", 1.0, 2.0, false),
            word("뒤", 6.0, 7.0, false),
        ];
        // The voice goes on between the second and the third word, and for a moment after the last one.
        let mut runs = VecDeque::from([(0.0, 2.2), (2.5, 5.0), (6.0, 8.0)]);
        let (mut out, mut last_end) = (Vec::new(), 0.0);
        write_words(&mut out, &words, &mut runs, 9.0, &mut last_end).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "{\"start\":0,\"end\":2,\"text\":\"앞 말\"}\n\
             {\"start\":2.5,\"end\":5,\"text\":\"\"}\n\
             {\"start\":6,\"end\":7,\"text\":\"뒤\"}\n",
        );
        assert_eq!(missed(&mut runs, last_end, 9.0), None);
        assert_eq!(
            missed(&mut VecDeque::from([(7.0, 9.0)]), 7.0, 9.3),
            Some((7.3, 9.0)),
        );
    }

    #[test]
    fn json_line_preserves_korean_join_and_escapes_controls() {
        let words = [
            word("안\"녕", 0.0, 0.5, false),
            word("하세요\n\\", 0.5, 1.0, true),
            word("한글", 1.0, 2.0, false),
        ];
        let mut out = Vec::new();
        write_group(&mut out, 0.0, 2.0, &words).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "{\"start\":0,\"end\":2,\"text\":\"안\\\"녕하세요\\u000a\\\\ 한글\"}\n",
        );
    }
}
