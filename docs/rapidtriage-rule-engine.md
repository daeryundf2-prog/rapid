# rapidtriage rule engine and IOC lookup

`--rules <file>` reads local rules in JSON, YAML or YARA text and marks the records they match. It works for `files`, `docs`, `artifacts`, `timeline`, `run` and `indicators`. No external service is asked.

Sample files: `docs/samples/rapidtriage-rules.sample.yaml` and `docs/samples/rapidtriage-rules.sample.json`.

## JSON and YAML rules

The file is a list of rules, or an object with the key `rules` that holds the list. JSON and YAML use the same keys.

```yaml
version: 1
rules:
  - id: credential-doc
    description: Documents with credential words
    severity: high
    tags: [docs]
    ext: [.txt, .docx]
    keyword: [password, credential]
  - id: watched-site
    description: Browser rows of a watched site in January
    artifact: browser-history
    domain: evil.example
    date:
      after: 2024-01-01
      before: 2024-01-31T23:59:59+09:00
```

A rule matches a record when **every** condition in it matches. A condition with a list matches when **one** of its values does. Text is compared without case.

| Condition | Other names | Matches |
|---|---|---|
| `ext` | `extensions` | The file extension, with or without the dot. |
| `path` | `path_contains` | A part of the full path. |
| `artifact` | `artifact_type`, `artifacts` | The exact artifact type. |
| `keyword` | `keywords` | A part of the text of the record. |
| `hash` | `hashes`, `sha256` | The hash of the file. Files are compared by SHA-256; MD5 and SHA-1 values match only rows of the indicator list. |
| `domain` | `domains` | A domain and its subdomains: `t.co` matches `a.t.co`, not `microsoft.com`. A value without a dot matches a whole label: `naver` matches `mail.naver.com`, not `navercorp.com`. |
| `url` | `urls` | A part of a URL or of the text. |
| `date` | `date_after`, `date_before`, `date_on` | The time of the record, with the keys `after`, `before` and `on`. For an artifact row this is its modified, visit, start, end or `timestamp` time, else the first time the timeline takes from that row (the sent time of a mail, the start of a process in memory). A value without an offset is read in the zone of its field: the row's `<field>_timezone`, else the zone the timeline declares for that field, else UTC. A wall clock of unknown zone (`local-unknown`, a mail `Date` without a zone) is used when the row has no other time of its own: it matches when it does in every zone from UTC-12:00 to UTC+14:00. When only the zone decides, the record does not match and is counted in `rule_set.date_undecided`. `on` is a UTC day. A bound without a clock time is the start of that UTC day. A record that holds only a day matches `after` and `before` when the whole day lies within them; `before` with the same day also matches. A record without a time does not match. |

Use only one name for each condition. The conditions may also stand in an object `conditions` inside the rule.

These keys only describe a rule and do not change what it matches: `id`, `name`, `title`, `description`, `severity`, `tags`, `author`, `reference`, `references`, `source`, `note`, `notes`, `version`. They are also allowed next to `rules`.

The file is refused with a message that names the rule and the part when:

- a key is unknown, for example a misspelt condition
- a rule has no condition, because it would match every record
- a value is an object or a nested list
- a hash is not an MD5, SHA-1 or SHA-256 value

In YAML, write a value that starts with `*` or has a backslash in single quotes: `'*.exe'`, `'C:\Users'`.

## YARA text rules

Files with the ending `.yar` or `.yara` are read as YARA-lite. This is not a YARA engine.

```yara
rule CredentialLeak {
  meta:
    description = "Credential words with a watched site"
  strings:
    $word1 = "credential password" nocase
    $word2 = "wire transfer" wide
    $site = "evil.example"
  condition:
    $site and any of ($word*)
}
```

Supported: text strings, the modifiers `nocase`, `ascii`, `wide` and `private`, and conditions made of string names, `and`, `or`, parentheses and `any`/`all`/`N of` `them` or a set. Text is always compared without case. The strings are looked up in one record, not in the raw bytes of a file.

A rule with any other construct is skipped as a whole, for example a regular expression, a hex string, `fullword`, `not`, `filesize` or a module. The other rules of the file are applied. A file without a usable rule, with a `global` rule or with a cut rule is refused.

## Output

| Field | Where | Content |
|---|---|---|
| `rule_set` | output | `path`, `format`, `rule_count`, and `skipped_rules` when rules were skipped. |
| `rule_set.skipped_rules` | output | `rule` and `reason` for each skipped rule. |
| `rule_set.date_undecided` | output of `artifacts` and `timeline` | `rule` and `count`: records that meet the other conditions of a dated rule, but whose time zone is not known and decides the date. A run has a warning for them. |
| `matched_rules` | record and output | The ids of the rules that matched. |
| `ioc_hits` | record and output | `rule_id`, `type` (`keyword`, `hash`, `domain` or `url`) and `value`; the output also has `count`. |

`matched_rules` and `ioc_hits` are absent when nothing matched. A run with skipped rules has a warning in `warnings` and in the report. In the output of `indicators`, `skipped_rules` is in `summary`, and `rule_status_message` names the skipped rules.
