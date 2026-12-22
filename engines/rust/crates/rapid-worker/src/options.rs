//! Command-line options of `rapid-worker parse`.

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ParseOptions {
    pub(crate) kind: String,
    pub(crate) source: String,
    pub(crate) case_id: String,
    pub(crate) source_id: String,
    pub(crate) max_records: usize,
}

impl ParseOptions {
    pub(crate) fn from_args(args: &[String]) -> Result<Self, String> {
        let mut kind = String::new();
        let mut source = String::new();
        let mut case_id = "CASE".to_string();
        let mut source_id = "SOURCE".to_string();
        let mut max_records = 100_000usize;
        let mut args = args.iter();
        while let Some(flag) = args.next() {
            match flag.as_str() {
                "--kind" => kind = required(args.next(), flag)?,
                "--source" => source = required(args.next(), flag)?,
                "--case-id" => case_id = required(args.next(), flag)?,
                "--source-id" => source_id = required(args.next(), flag)?,
                "--max-records" => {
                    max_records = required(args.next(), flag)?
                        .parse()
                        .map_err(|_| "--max-records must be a positive integer")?;
                    if max_records == 0 {
                        return Err("--max-records must be greater than zero".to_string());
                    }
                }
                value => return Err(format!("unknown parse option: {value}")),
            }
        }
        if kind.is_empty() {
            return Err("--kind is required".to_string());
        }
        if source.is_empty() {
            return Err("--source is required".to_string());
        }
        Ok(Self {
            kind,
            source,
            case_id,
            source_id,
            max_records,
        })
    }
}

fn required(value: Option<&String>, flag: &str) -> Result<String, String> {
    value
        .cloned()
        .ok_or_else(|| format!("{flag} requires a value"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_noop_options() {
        let args = vec![
            "--kind".to_string(),
            "noop".to_string(),
            "--source".to_string(),
            "/case".to_string(),
            "--case-id".to_string(),
            "CASE-1".to_string(),
            "--source-id".to_string(),
            "SRC-1".to_string(),
        ];

        let parsed = ParseOptions::from_args(&args).unwrap();

        assert_eq!(parsed.kind, "noop");
        assert_eq!(parsed.source, "/case");
        assert_eq!(parsed.case_id, "CASE-1");
        assert_eq!(parsed.source_id, "SRC-1");
        assert_eq!(parsed.max_records, 100_000);
    }

    #[test]
    fn parses_file_inventory_limit() {
        let args = vec![
            "--kind".to_string(),
            "file-inventory".to_string(),
            "--source".to_string(),
            "/case".to_string(),
            "--max-records".to_string(),
            "10".to_string(),
        ];

        let parsed = ParseOptions::from_args(&args).unwrap();

        assert_eq!(parsed.kind, "file-inventory");
        assert_eq!(parsed.max_records, 10);
    }
}
