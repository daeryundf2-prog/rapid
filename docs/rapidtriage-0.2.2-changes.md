# Rapid 0.2.2: every change in detail

`CHANGELOG.md` gives the summary. This list names the fields, statuses and rules that changed, for those who read the
output files or compare results of 0.2.1 with those of 0.2.2.

- New English aliases are considered after existing mobile row rules, and unknown units stay unassigned.
- Mail lists and reports distinguish submission, delivery, mailbox item creation and times of unknown purpose.
  Cloud mail keeps the selected field in `timestamp_source` and its meaning in `timestamp_kind`. Only an
  actual message header is called Date and fills `date`; a date column of an export is a sending time by that column.
  An Outlook mail with a delivery time alone leaves `sent_at` empty and has that time in `timestamp` with the kind
  `delivered`. A decision on a timeline event that changes its kind this way waits for the examiner on `--resume`.
- Cloud export roots recognize localized mail, message, file and account columns while keeping the original row.
- File lists, search index exports and usage counters share localized table parsing and retain the recorded column names.
- Event log tables recognize localized identities, times and provider fields in CSV, JSON, HTML and XLSX.
- Mobile imports read XLSX worksheets and HTML tables and skip title and blank lines before a table header.
- Korean call durations, directions and outcomes are interpreted and domestic mobile numbers carry a separate international form.
- Mobile exports recognize Korean and Japanese columns in context and keep the source row, including unknown headings.

- Windows Search keeps indexed files with unknown presence when the original drive or the extent of the
  copy is unknown. A caller with verified full-volume copies can pass their exact roots and original drive
  letters to `WindowsSearchIndexProvider(verified_volumes={root: "D:"})`. Extraction errors prevent a
  missing-file finding. An ordinary folder scan defaults to unknown.
- New artifact JSONL streams store the original zero-based ordinal in `_rapid_jsonl_index`. Readers check
  it before reopening a citation. Older streams can be checked against the saved preview only. Keep the
  summary and stream together. If a record is missing, preserve both files and check the original source.
- ZIP searches and case imports keep the exact spelling of member and file names. Hash-based tag propagation
  starts from the rows carrying each tag. Selection CSV files keep the original row pointer under
  `원본 행 위치` alongside the physical offset.
- Mail summaries distinguish creation, receipt and sending. Date-only records remain eligible for overlapping
  time windows without acquiring an assumed UTC instant. File comparison preserves 100 ns differences.
- Windows collectors keep separate stream copies when NTFS attribute numbers repeat. They report damaged
  inputs and distinguish file modification times from events in WER, Defender and firewall logs. Registry,
  task, USB and program activity records use the original key, user and path where available.

- The lists of archives, pictures, documents and other files in the console show and sort by the file time
  the evidence keeps, also for a file taken out of an image; a time without a zone (FAT) stays unmoved. Only
  where the evidence gives none is the time of the copy shown, marked `사본` in the cell and in the CSV.
  A run made by a version that did not record where its file times come from keeps that mark. The artifact
  workbook holds the same times as the lists and says beside each where it comes from. A run without a case
  database shows the times of its own file listing. PowerShell history, WebCache, BITS, Defender, Superfetch,
  ETL, scheduled task, hosts and other rows dated by their file follow the same rule, and the date and text
  filters and the order of these lists use the time that is shown. A kind of more than 200,000 rows is still
  ordered by the stored time. A file whose own name holds `::` no longer gets the time of another file.
- The 특이사항 rules that compare a file time (archives, pictures, documents, shortcuts, USB) use the time the
  evidence keeps, not that of the copy, which could flag the moment of the analysis. Without such a time
  the rule does not compare, and the run says how many rows that was, by the Korean name of the rule. It says
  so separately when the file listing was cut at its limit, not read to the end or lacks the file. A web page
  taken out by Sleuth Kit is likewise not compared with the web log, and the time of its extraction is no
  longer given as the time of the page.
- A run that finished its stages but met evidence it could not open or found damaged is shown as 일부 in the
  console, in the report and by `rapidtriage run` and `run-plan`, not as 완료, and 처리 문제 and the report name
  the file. That covers folders and files that do not open, damaged documents, ZIP, EGG, ALZ and ISO files,
  Outlook mailboxes and items, pictures, shortcuts, Jump Lists, Prefetch files, registry hives and event logs,
  and zeroed pictures and videos. Damage inside a RAR, 7z or video file is not detected.
- A file of 0 bytes is shown as an empty file, not as damaged, and does not make a run 일부. The `._name`
  companions macOS writes on other volumes stay in the file list and are not read as documents, mail or
  archives, so they cause no damage warnings. A Python `.egg` is read as the ZIP file it is, and a PDF whose
  page list is empty is not called damaged.
- A systemd journal entry with a value that could not be decoded makes the run 일부 and names the file. When the
  value is packed with Zstandard and this installation cannot unpack it, the message says that, not damage.
- The count of files that did not open is right for more than 200 refused documents, and an empty file whose
  path is too long to write out is not called unreadable.
- What a run could not read is no longer reported as finished or absent. An event log, `.evt` file or
  Recycle Bin record that is refused or damaged, and a folder that cannot be opened, are named in the
  report, in 처리 문제 and in 분석 못 한 데이터. An event log with zeroed blocks is said to be read in
  part, not to have shortened values. Items in the case report say which part could not be read.
  A run with such a file is not called `전부 완료`.
- The case report dates a picture, an archive, a Recycle Bin record without a deletion time and other
  records that only have the time of their file by the time in the evidence. When only the time of the
  analysed copy is known, the report says so and does not sort by it.
  The lists of the console name that time `파일 수정(사본 기준)`.
- File times of FAT and exFAT volumes are shown in the viewer as recorded, without a time zone, as the
  list and the report show them. They were moved by nine hours in Korea.
- The search of the console reads documents to their end. It stopped after 65,536 characters, so a word
  late in a chat export or a log gave no result. The search index of an earlier run has to be rebuilt.
- KakaoTalk exports that are read as documents only are named instead of `해당 기록을 찾지 못했습니다`;
  bytes without a mail header are no longer listed as a mail; addresses in the program's own format
  notes are no longer listed as addresses of the evidence; one unreadable picture no longer closes the
  gallery.
- `rapidtriage verify` calls the search index and analyses made by the console unverified, not a failure.
  A case report writes the marks it was made from to `rapidtriage-review-records.json`, so
  `report-numbers` can check its counts, and calls their number `표시한 항목 수`.
- Every report format, also the hash list and the summary, says beside an item that its file could not be copied in
  full from the evidence, with the listed size. This holds for records and archive members in such a file too.
- `report-numbers` no longer fails an unedited report because a download, a synced file or a mail attachment has
  another size than the file its record is in. The count of bookmarks has one name, `북마크한 항목 수`; reports with
  the earlier name are still read.
- Documents of 0 bytes are listed also when a run reads one folder of an image (seizure mode), and are counted as
  such instead of as possible scans.
- A run time slot of a Prefetch file that holds no readable time is named in its place in the report and the list,
  and the states of logon sessions and event records are shown in Korean.
- A case DB whose stored schema version is not a plain number (`v2`, ` 2`) is refused as an unsupported case DB
  and left unchanged, instead of ending with an unexplained error or being read as another version.
- An evidence folder whose path is longer than the system allows is counted as an unread folder
  (`directory-unreadable`) and the other files are processed, instead of ending the run without any result.
  The message for a path that is too long no longer names Windows on other systems and says that the
  evidence folder may be the long one.
- A named pipe, socket or device file with a document name is listed in the documents with the reason why its
  content was not read, instead of stopping the documents stage for good while it waits for the pipe.
- After a `--resume` that took in changed evidence, the file list passes its own output schema again: its rows can
  be bookmarked in the console and with `case`, and a bookmark whose file moved to another row follows it instead
  of keeping the position that now holds another file.
- A result file of a run, scan or report (`rapidtriage-files.json` and the others, also `rapidtriage-timeline.json`,
  the timeline report and `rapidtriage-run-report.md`) is written beside and put in place when it is complete: a run
  again or a `--resume` into a finished folder that fails on a full disk or is stopped leaves the earlier complete
  file, not a cut one, and a first run leaves no empty file.
- With `--extract`, a copy whose path in the output folder would be longer than the system allows is left out
  with the reason `destination-path-too-long` and its path length in the extract list, and the other files are
  copied, instead of ending the run without a summary or report. A full disk still stops the extraction.
- `case-backup` refuses a SQLite file that is no case DB (for example an evidence database with its `-wal`)
  before it is opened for writing; before, the backup went ahead and the `-wal` was written into the evidence file.
  A case DB in WAL mode on read-only media (a write-protected disk or share) is still backed up. When the read-only
  check of a refused WAL database made SQLite write its index (`-shm`) beside it, the refusal names that file.
- A resumed run lists a newly unreadable file and names unreadable folders just as a first run does. Its audit verifies without temporary copies.
- `rapidtriage bundle` into the folder of a finished bundle keeps that bundle until the new one is complete: a
  rebuild that fails part way (full disk) leaves the earlier bundle as it was, and its folder still verifies. This
  holds too when a member cannot be set aside because a program holds it open (a PDF in a viewer on Windows).
- Stored results of the photo, mobile export, adb backup and browser readers corrected below are made again on the
  next `--resume`.
- A full Telegram Desktop export (`result.json`) gives its owner (`personal_information`) as a `mobile-account` row with
  the phone number, not as one more contact, and contacts are named from `first_name` and `last_name`.
- The WAL frame preview of the SQLite viewer says which frames SQLite applies (`committed`, column `SQLite 적용`): frames
  after the last commit frame belong to a write that never finished and are not applied even when their checksum holds.
  Before, they read as valid frames only. A preview that stops before the end of the WAL leaves them `미확인`.
- Rule `mobile.call_to_unsaved_number` (v3) takes the sender of an incoming message and the recipient of an outgoing
  one as the other side, so texts from saved contacts no longer make the phone's own number an unsaved one. A message
  with both numbers and no direction has no other side; the `counterpart` of `mobile.deleted_calls_sms` follows the same rule.
- Rule `mobile.deleted_calls_sms` (v2) reads a Deleted column of an export as the flag it is: `Yes`, `true` and `1`
  are deleted messages and calls, `Not deleted`, `No`, `0`, `Undeleted` and `Intact` are not. Before, it missed the first
  and flagged `Not deleted`.
- adb backups (`.ab`): the row counts of a database member include its `-wal` (and `-journal`) from the same
  backup when the database is unpacked for the app readers, so a WhatsApp `msgstore.db` with its messages in the WAL
  no longer reads 0 rows. A count made without a companion that is in the backup names it in
  `companion_members_not_counted`.
- Deleted rows read back from the free pages of a browser `History` database say when the reading limits (20 rows,
  20 cells per page, 10 free-list trunks) stopped the recovery: every `sqlite-deleted-record` row carries
  `recovery_limits` with the free pages not examined and the cells not read, and the collection notes say it too.
  Free pages that a damaged free-page list keeps out of reach (a wrong count in the header, a loop) are not called a
  reading limit: they are `freelist_damage` with their count and the damage found, and the note says so.
- A photo whose GPS position has no N/S or E/W reference is no longer put in the northern and eastern half of the
  world: it has no latitude, longitude or map marker (`gps-hemisphere-unknown`), and the stored degrees stay in
  `coordinate_degrees_without_hemisphere`.
- Telegram Desktop exports: a pinned-message notice (and every other service message that names a message) keeps
  its own number as `message_id`; the message it pinned is `reply_to_message_id`. Before, the notice took the
  number of the pinned message, so one conversation had two messages with that number.
- A mobile export (Cellebrite, Oxygen and other CSV or JSON reports) saved in cp949 or UTF-16 keeps its message text:
  the encoding is found as for the other exports (UTF-16 by its mark, UTF-8, then cp949) and named in
  `source_encoding` of the source row. A file that fits none of them is read with U+FFFD and says so in
  `source_read_errors`; before, both were read as UTF-8 without a word, and UTF-16 split one message into several.
  UTF-8 text with a damaged byte is not taken for cp949 (an accented letter is a cp949 character too): it stays
  UTF-8 with U+FFFD for the damaged byte and says so, in mobile exports and in SRUM and Windows Search exports.
  A UTF-16 export copied one byte short stays UTF-16: its records are read whole, and the single byte at its end is
  left out and named; before, it was read as UTF-8 and each record split into several rows.
- A photo whose GPS time is damaged (an hour of 4294967295) no longer stops the photo collection: its GPS time is
  left unread (`gps-timestamp-unreadable` in `parse_notes`) and the photos after it are read. A file that a media
  reader still cannot take is named with its error in the collection notes, and the next file is read; a file
  that cannot be read, or that changed while it was read, gets its `collection-error` row as in other collectors.
- An event-log record with a built-in detection row beside it (System 104, BITS, 7045, 4104 and the
  others) is counted and flagged once by the triage rules, not twice.
- A BAM/DAM row read from the Windows 10 1709–1803 key `Services\bam\UserSettings` cites that key, not the
  `State\UserSettings` key of later versions that is not in the hive.
- A scheduled task file that is present but damaged or unreadable is no longer reported as missing from the
  Tasks folder (`TaskCache에는 있으나 작업 파일이 없음`): the TaskCache check says the file is there and could
  not be read.
- A pre-Vista `.evt` record with an invalid UTF-16 character in one of its strings no longer ends the reading
  of the log: the character is shown as `�`, the record keeps the stored bytes of that string, and the
  records after it are read. The default event-log collection keeps that mark and those bytes on the event row too.
- A Windows 2003–7 ShimCache whose header counts more entries than its table holds is decoded: its entries
  keep their times and cache order, and `cache_decode_status` is `fewer-entries-than-header`.
- A scheduled task, service or 4698 command written as `%APPDATA%`, `%LOCALAPPDATA%`, `%TEMP%`, `%PUBLIC%`,
  `%USERPROFILE%` or `%ProgramData%` counts as the user-writable folder it names, as its expanded path does. The
  folders the rules leave out (`%LOCALAPPDATA%\Microsoft\OneDrive` and the other per-user updaters) are left out in
  that form too, so such an autostart is no longer flagged only because it is stored as a variable.
- A Defender MPLog copied with one stray byte at its end, or holding an invalid UTF-16 character, gives its
  events instead of none; every MPLog has a file row with its line and event counts and what was replaced.
- The `path` of a Defender MPLog line runs to the end of its field: `C:\Program Files\Vendor Tool\agent.exe`
  instead of `C:\Program`.
- Chrome, Edge, Opera and the other Chromium profiles of Windows XP/2003 (`Documents and Settings\<user>\Local
  Settings\Application Data\…`) are collected like those of later Windows versions.
- Every action of a scheduled task is judged, not only the first: an action appended to a benign task gets
  the task's risk flags and `accounts.task_suspicious`, which names that action's command.
- A SRUM row whose `TimeStamp` holds OLE date 0 (the "no date" value) or a date before 1900 has no record
  time (`not-decoded`) instead of 1899-12-30; the stored value stays in `row_fields`.
- The 34 rules whose results the Windows fixes above change (an event judged once, damaged task files, every task
  action, the user-folder variables) cite a raised version (`<rule id>@<version>`), so flags made before and after
  these fixes can be told apart.
- A folder of the evidence that cannot be listed no longer ends the macOS Unified Log collection: the folders after
  it, the other `.logarchive` folders and the `timesync` files of the same store are read, and the folder is a
  `read-error` row with `unread_directory`.
- A systemd unit file or drop-in that is an absolute link (`systemctl link`, `Alias=`) is followed inside the
  evidence, not on the analysis machine: the unit's row cites the evidence file and names the link in
  `unit_link_path` and `unit_link_target`. A link whose target is not in the evidence is a `link-target-missing`
  row instead of the analysis machine's file of the same path.
- An account with two lines in `/etc/shadow` shows the first one, which is the one a login uses (glibc, pam_unix),
  not the last: an empty password followed by a locked line is `empty` with `login-without-password`. The later
  lines are named in `shadow_duplicate_lines` with the flag `duplicate-shadow-entry`.
- The Linux collector reads the shell history, SSH keys and user systemd units of every home that `/etc/passwd`
  names (`www-data` in `/var/www`, a database account in `/var/lib/…`), not only of `/home/*` and `/root`; their
  rows carry the account name. A home that is an absolute link is followed inside the evidence.
- A Linux log beyond the read limit (`auth.log`, `secure`, `audit.log`, `dpkg.log`, apt and yum logs, plain or
  compressed) keeps its last 100,000 lines and 16 MiB, not its first: a login that ends a run of failed logins is
  no longer the line that is cut. The row of the limit names the first line read (`first_line_read`,
  `first_line_read_time`, `kept_rows: newest`) and every row keeps its line number in the file. `wtmp` and `btmp`
  keep their newest 10,000 records the same way (`kept_rows`, `earliest_read_at` in the summary).
- A pending at(1) job (`/var/spool/cron/atjobs`, `/var/spool/at`) is no longer read as a crontab, which put a
  download command in the schedule column and dropped its risk flags. Each command of the job is a cron row with
  parser `linux-at-job`, the run time of the job name (`scheduled_at`), its queue and number, and the uid, gid and
  account from atrun's header; the at output spools are not read as crontabs.
- A launchd plist (LaunchAgents, LaunchDaemons) that cannot be parsed is a `plist-unreadable` row, and its
  launch-agent row is `unreadable` with `run_at_load` and `disabled` unknown (`null`) instead of a plist that
  starts nothing. White space before the XML header, which launchd accepts, no longer stops the reading.
- FSEvents logs of macOS 14 and later (`3SLD` pages) are read: paths, flags, event and node identifiers, and the
  record's added 4-byte value as `v3_unknown_value`. They had zero records (`unsupported-page`).
- A journald entry-array slot that points at a later, valid entry no longer hides the intact entries between: the
  slots kept are the longest run whose offsets grow, and only the slot out of order is an `invalid-entry-order` row.
- A systemd service whose `ExecStart` comes from a drop-in names that file in `exec_start_files`, and every unit
  row has the SHA-256 of each drop-in it read (`drop_in_sha256`, in the order of `drop_in_files`); the row cited
  the unit file alone, which does not hold that command.
- A system account (`daemon`, `mail`, …) whose shell field is empty, which is `/bin/sh`, is listed with
  `interactive-shell` like one with a written login shell; it was left out of the account list.
- A sudo log line is read in the order sudo writes its fields: a working folder named `x ; COMMAND=…` no longer
  replaces the command and empties the run-as user.
- A systemd service with `User=0` gets `runs-as-root` and the score of one with `User=root`.
- A syslog line of Dec 31 written late, after a line of Jan 1, no longer counts as a second year change:
  `years_before_last_line` of the lines before it is one year, not two (BSD-time logs: `auth.log`, `yum.log`).
- An `authorized_keys` line whose option names the key type (`command="…/ssh-ed25519-audit"`) keeps its
  `key_sha256`; it was empty.
- A user timer in a home that starts a system-wide user unit (`/usr/lib/systemd/user`, `/etc/systemd/user`) shows
  that unit's command in `exec_start`, as systemd's user manager joins both places; a unit of the home still wins.
- A FSEvents log whose gzip stream is damaged before its first page is `damaged-compression` with no records, and
  one that unpacks to no FSEvents pages is `unrecognized-content`; neither offers text found in its compressed
  bytes as paths or strings.
- The crontabs of macOS are read: the users' tables (`/usr/lib/cron/tabs`, a link to `/private/var/at/tabs`) and
  `/etc/crontab` give `macos-cron-entry` rows (`macOS 예약 작업(cron)` in the tree) with the risk flags of Linux cron
  rows, and the rule `antiforensics.linux_autorun_runs_something_changeable` (version 3) judges them too.
- A sudo command whose arguments hold ` ; TTY=… ; USER=… ; COMMAND=…` stays a run command with its real run-as user;
  it was read as refused, with the fake fields. A line that a folder holding ` ; USER=` makes readable in more than
  one way leaves the run-as user and the folder empty, lists the readings (`run_as_candidates`, `cwd_candidates`) and
  has the risk flag `sudo-fields-ambiguous`, instead of taking the first one.
- journald entry-array slots that go backwards to something that is not an entry are left out one by one; a run of
  them no longer outnumbers the intact entries before and drops those as `invalid-entry-order`.
- A healthy compressed log that unpacks past 1 GiB is no longer called damaged (`damaged-compression`): its row is
  `unpacked-size-limit`, says that the kept lines end where unpacking stopped and that the lines after it were not
  read, gives no line count of the file, and the cut piece of a line at the stop is not a line. A damaged log's limit
  row no longer calls the end of what could be unpacked the file's last lines.
- On a disk that ignores case (macOS, Windows), a systemd unit link or a passwd home that differs from an evidence
  folder only in case (`/OPT/App`, `/Var/WWW` for `opt/app`, `var/www`) no longer reaches that folder; Linux names
  are compared as stored, so such a link is missing and such a home has no files, as on the evidence system.
- A job of `/etc/crontab` on a macOS volume is one `macos-cron-entry` row; the Linux collector no longer reads that
  file too, which gave a second `linux-cron-entry` row and a second hit of the autorun rule.
- A macOS cron job that runs a file of `/Users/Shared` or `/private/var/tmp` has `user-writable-exec-path` and meets
  the autorun rule, as a LaunchAgent running it does; macOS cron rows used the folders of Linux (`/home`, `/dev/shm`).
- An at job written by at 3.1.14 or later (RHEL 10, current Debian) no longer has the two lines of at's here-document
  (`${SHELL:-/bin/sh} << 'marcinDELIMITER…'` and the closing delimiter) as scheduled commands with risk scores.
- Volatility 2 `netscan`: an IPv6 endpoint written without brackets (`:::0` of every TCPv6 listener,
  `::1:5357` of a loopback connection) is read as `[host]:port`, so these rows are no longer flagged
  `external-network-connection`.
- Volatility process start and exit times (`CreateTime`/`ExitTime`, Volatility 2 `Start`/`Exit` and
  `Time created`/`Time exited`) and socket creation times (`Created`) are read into `created_at` and
  `exited_at` in UTC and appear in the timeline, instead of staying only in the original row (`raw`).
- A minidump with a stream that points past the end of the file (a cut copy) keeps its header time, process
  ID and the other streams; the lost stream is named in `minidump.unreadable_streams` and the row is flagged
  `minidump-stream-unreadable`, instead of the whole parse being dropped as `minidump-header-truncated`.
- A memory dump that cannot be opened gives an unreadable-source row (`collection-error`) instead of a dump
  row that says no indicators were found. A read error during the scan is kept in `read_errors` and flagged
  `memory-dump-read-error`, and the recommendation says that the unread part was not searched.
- A public IPv4 address after `@` is an indicator: the target of `ssh root@203.0.113.50`, `scp … admin@…:/tmp/`
  and of a URL with credentials was dropped as a version string (`ip:version-like`).
- A `--rules` rule with a `date` condition matches an artifact row by the time the timeline takes from it
  when the row has no modified, visit, start, end or `timestamp` time: a mail by its sent or received time, a Volatility
  process by its start. Before, these rows never matched a dated rule.
- A URL with lower-case percent-encoding that begins with `d`, `s`, `u` or `x` (`%d0%bf` of Cyrillic and other
  UTF-8 text) or with the IIS `%uXXXX` encoding is an indicator, not a printf template (`url:format-template`).
- A URL with a pair of parentheses in its path (`https://evil.example/invoice(1).exe`) is listed whole instead
  of cut before `(` into a URL that is not in the evidence. A URL written inside parentheses still ends before `)`.
- A text TI feed (`--ti-feed list.txt`) reads an address range (`203.0.113.0/24`, which then matches the IP
  indicators inside it), a hosts-file line (`0.0.0.0 evil.example`, the name only) and a line with a `#` comment
  as what they hold, instead of loading each whole line as a domain that never matches. A feed value no
  indicator can equal is counted in `skipped_value_count` of the feed source, with samples, instead of being
  counted as a loaded indicator.
- A value listed by two TI feeds (or twice in one) keeps its first listing and names the others in
  `ti_enrichment.other_feed_rows`; `feed_conflict` says when their severity or classification differ. Before,
  the last feed silently replaced the first, `malicious-c2` by `benign-cdn` included.
- Volatility JSON and JSON Lines saved by PowerShell are read: UTF-8 with a byte order mark (`Out-File -Encoding
  utf8`) and UTF-16 (`vol … -r json > pslist.json` in Windows PowerShell 5.1) gave no rows, and a JSON Lines
  file with a mark lost its first row.
- Volatility 3 `windows.netstat` output gives `memory-network` rows like `netscan` instead of being skipped
  without notice; Linux and macOS `pslist` rows take the process name from `COMM` and the offset from
  `OFFSET (V)`, and Volatility 2 `psscan`/`netscan` rows the offset from `Offset(P)`.
- A URL recovered from memory or a pagefile is a search query only on a search engine's result page (the
  engines and fields that browser history reads) or as a prompt to an AI service. `?p=4512` of a blog post was a
  search term that raised the dump's risk, and any host containing `google.` was a search engine.
- A URL recovered from memory that is longer than the 248 characters kept as its value is marked
  `value_truncated` with its `source_length` (`source_length_is_minimum` when it runs past the bytes read),
  instead of standing as a shorter URL with nothing to say that it was cut.
- An Apache or nginx access-log field with an escaped quote (`\"`) is read to its real end: a User-Agent such as
  `Mozilla/5.0 \"x\" () { :; }; /bin/bash -c powershell whoami` was cut at the first `\"`, and the request lost
  its `powershell`, `whoami` and `shell` flags in the suspicious-request and webshell counts.
- A mail `Date` whose zone names no offset (minutes over 59 such as `+0960` or `-0075`, or hours over 23) keeps
  its clock without a zone, as an unknown zone does. `+0960` was read as +10:00 and `-0075` as -01:15, a UTC time
  the mail never stated; `+2400` gave no time at all.
- A Volatility `netscan` peer in IPv6 unique-local space (`fd12:…`, `fc00::/7`) or an IPv4-mapped private address
  (`::ffff:192.168.1.10`) is local, as `192.168.1.10` and `fe80::` are, and no longer flagged
  `external-network-connection`.
- A `--rules` `date` condition reads a time without an offset in the zone of its field (the row's
  `<field>_timezone`, else the zone the timeline gives the field). A mail `Date` without a zone, an installation
  date or a USB connection time of unknown zone is no longer compared as UTC, which matched or missed a dated rule
  by up to 14 hours; the row's next time of known zone is used, and a row with none does not match.
- A TI feed address range that holds private, reserved or other non-global addresses (the bogons `10.0.0.0/8`,
  `172.16.0.0/12` and `192.168.0.0/16` that FireHOL level1 lists next to attacker networks, or `0.0.0.0/0`) is
  not loaded and is counted in the feed source's `skipped_range_count` with samples and a note, and a range never
  matches a non-global address. Every private address of the evidence was a high-severity TI hit.
- A text TI feed line gives one value, its first word (a hosts-file line its names); a `;` or `//` comment is
  dropped like a `#` comment, and other text after the value is counted in `ignored_text_count` with samples.
  Every word was loaded, so `paypal.com` of `phish-login.example ; impersonates paypal.com` became a malicious
  feed domain and a high-severity TI hit.
- A TI match names every feed listing that matches the indicator, not only the closest: an address listed exactly
  by one feed (`benign-cdn`) and inside a range of another (`malicious-c2`), or a URL and its host, give the
  other listings in `ti_enrichment.other_feed_rows` with their `value` and `matched_on`, and `feed_conflict` says
  when they disagree. The range's judgement was dropped without notice.
- A chat link with parentheses in its path (`<https://en.wikipedia.org/wiki/Foo_(bar)|Foo>`) gives the URL without
  its label; the label after `|` was joined to the URL indicator, with or without the native worker.
- Volatility 2 times written with `--tz` are read: `2024-03-01 18:15:00 KST+0900` by its offset, and a time that
  names its zone without an offset (`… KST`) as a clock of unknown zone (`created_at_timezone: local-unknown`,
  `created_at_zone_name`) that the timeline shows as such. Both were dropped without notice; a time cell that
  still cannot be read is named in `time_unparsed`.
- A minidump whose MiscInfo stream lies past the end of the file, or whose module list or other stream the end
  of the file cuts, names that stream in `minidump.unreadable_streams` (with `available_bytes`, or
  `read_count`/`stated_count` of the modules) and is flagged `minidump-stream-unreadable`. The lost process ID and
  creation time and the missing modules were not mentioned.
- Baidu (`www.baidu.com/s?wd=…`, `m.baidu.com/s?wd=…`) is a search engine again for URLs recovered from memory,
  and browser history reads its search words; it was lost when the memory URL classes took the engines of browser
  history.
- An `.eml` that starts with a UTF-8 byte order mark, empty lines or a `>From ` line is read as the mail it is, in the
  mail list, the document search and the viewer. A file is called a damaged mail only when it has no header and its bytes
  are not text; a text without headers is listed with its body.
- A verdict on a row of a Google Takeout, iCloud or Microsoft 365 export, or on the export archive itself, stays when only
  the program's own manifest, its hashes and its list of open checks changed.
- A verdict on a row that records neither a name nor a time (a process of a memory image, an SSH key) stays when a newer
  reading adds fields: the new row has to hold every value of the old one, be the only one that could be meant on both
  sides, and the file has to have as many such rows as before. Otherwise the verdict is counted and named as not carried
  over, as for a memory connection whose address text changed (`45.33.32.9` to `45.33.32.9:443`, `::1:5357` to
  `[::1]:5357`).
- A systemd journal or a macOS Unified Log file that is refused, cut or damaged is named in the report and in 처리 문제 with
  the reason, and the run is `일부`, not `전부 완료` / `이상 없음`. One read up to a limit of the program is named with the
  number of records read.
- A systemd unit link whose target is not in the evidence (`/run/…`, `/snap/…`) is noted as `링크 대상이 증거에 없음`; it no
  longer counts as a damaged file and no longer makes the run `일부`.
- A TI feed line such as `192.168.1.10/32` is that address, not a range, so a private one is loaded as the note on ranges
  says. `rapidtriage indicators --ti-feed` prints for each feed how many indicators were compared and how many ranges,
  values and lines were not used, and names the indicators that feeds judge differently. An indicator in the case report
  carries the same, when its run holds that output.
- What is not known is no longer shown as known. Event records of a log with a damaged file signature are
  `활성 여부 미상` in the timeline and the report, not recovered or inactive records. The viewer shows a file
  with a very long path with the times of the evidence, not with the time its copy was recovered. A deleted
  file whose location may be in a damaged line of the recovery log says so, and a mailbox item that two
  folders claim names both folders instead of a damaged folder table.
- A value that was not read is no longer shown as another value. Windows Prefetch: a damaged first run slot does not
  make the second run the last one, the hash comes from the header and not from the file name, a file of unknown version
  is no execution, and load order, reference counts and volume tables say when they are incomplete. Shortcuts and Jump
  Lists: an icon, an argument, a cut relative path or a path list cut at the reading limit is not the target, a folder is
  not an opened document, and scanned candidates are not counted as decoded entries. ShellBags: a cut name ends in `…` in
  every path below it, files and keys without a number are not opened folders, and one exported key is one row. Recycle Bin:
  a folder that cannot be listed gives `unlisted` instead of a missing `$R` file, and an unread size is empty, not 0.
- Times: a date without a clock time and a time that cannot be read are counted apart instead of being placed at midnight
  or left out, an end date covers the whole day in every filter, and `--resume` collects a file whose time changed again.
- NTFS, registry and event log: damaged names and unread parts of a hive or `$UsnJrnl` are named with their place, a list
  that was not decoded to its end is not called complete, and a chunk written as the format says gives no warning.
- Browser hosts with an IPv6 address, mail and cloud hosts, Viber counterparts, repeated chat texts, iOS backup lists
  without a `Files` table, search hits inside one archive and Windows Search items of a renamed file are told apart.
- A submitted copy that changed while it was read is left out with its reason, and a copy that lost data says so.
- The document list of an image copied with Sleuth Kit also holds its documents of 0 bytes.
- Stored results of the corrected readers are made again on the next `--resume`. A search index of an earlier version
  answers no query until it is built again, instead of finding nothing in `data.<field>:`.
- A verdict on a file as a whole (Prefetch file, shortcut, Jump List, hive, event log) stays with its row when a later
  version records more of the file. When a value itself reads differently, the run says how many verdicts to look at again.
- A verdict stays with its row when only the version of a parser changed. It was lost for rows without a name of their own,
  such as SRUM and Windows Search candidates, and for nearly every row of cloud exports.
- The number check of a report (`report-numbers`) no longer passes what it did not compare. It reads the
  sizes of the hash list, the number of folder items and values with a space before the unit. A missing
  recorded size or unresolved citation gives `incomplete`. A legacy hash row without a citation can be
  checked when the manifest items with its displayed path and SHA-256 state one size. Large whole numbers are
  compared exactly, and the size of a document in a ZIP is not compared with that of the ZIP. Rows of the
  hash list name their citation.
- A report says how many bookmarks it was made from instead of calling all of them reviewed, and calls the
  size of a split image a subtotal while the size of a part is unknown.
- Files get the same NTFS times whichever list was opened first, a file deleted by its MFT record is also in
  the list of deleted files, and an exported `$MFT` is not shown as the source image of a file.
- The folder tree opens a folder whose name ends with a space, an absolute path below a folder with a letter
  such as `ß`, and each of two folders that differ only in case on a medium that keeps them apart.
- 미할당 공간 counts and opens only carved matches found in free space, not those inside files. A carve made
  before this version has no such record; run it again to tell them apart. Its rows say where they were found
  (`찾은 곳`, `deletion_state=`).
- Conversations of two messenger accounts, or of two messengers, with the same number are two conversations.
- A list across several kinds counts unreadable rows once and keeps skipping to the requested row after a
  short page. An extraction with a long name can be downloaded and is in the export history.
- A record is no longer shown with facts of another one. Registry values are read from the selected key;
  a folder name shared by two profiles gives no SID; NTFS times join only the volume of their `$MFT`; a
  mailbox item keeps its own folder, size and time; a jump list time belongs to the first link of its
  stream; a recycled file whose owner is not known stays a candidate of every matching `$I`; a link in a
  template profile or in a copied Office `Recent` folder is not an opened document.
- What cannot be tied to one record is kept and named instead of guessed: Viber rows without a usable
  event id (`연결되지 않은 행`), mails that only the folder list still names, event records of a log with a
  damaged file signature, and mail recipients without a name or address.
- One damaged row no longer stops a run: an impossible UTC offset, an indexed drive root and an odd name in
  the deleted-file folder. A resume after an interruption rebuilds the file rows, and a cut result is
  collected again before new evidence is merged into it.
- An extraction keeps every selected file when two names become one, or when a file has the name of the
  manifest. The viewer opens a file whose name ends with a space or looks like a ZIP address, and the
  report says that a document of a ZIP has the hash of its archive.

- A case-database import of a run whose evidence file can no longer be read keeps the hashes the run recorded for it,
  so hash search, tag propagation by hash and the report's source hashes find the file again.
- A review tag over 60 characters or with a control or format character is refused with 422, as when a tag is made,
  instead of being dropped from the mark; the action API's `dry_run` preview refuses it too. A row id written with
  leading zeros (`007`) is refused instead of storing a second mark the console never shows.
- `case-db-report-export` with `include_all` leaves out marks set back to their defaults, as the board and the run
  submission do.
- An E01/Ex01 set of more than one segment is no longer reported as fully hashed in preflight when only the first segment
  file was hashed; the full-source hash slot stays pending.
- Sleuth Kit reads a split raw image only up to its first missing part, as the built-in reader does, and the run warnings
  name the parts left out; before, parts after the gap were joined at the wrong offsets. A stage folder an earlier
  version recovered that way is moved aside and recovered again, and the validation plan's Sleuth Kit commands read the
  same parts.
- NTFS volumes with more than 1,000 output-name collisions list each renamed file under its own path in
  `existing_files.jsonl`, so it keeps its own `$MFT` times.
- Event log rows flag encoded PowerShell as Windows starts it (`powershell.exe -nop -w hidden -enc`, `-e`, `-ec`, `pwsh`)
  and `vssadmin.exe delete shadows`, quoted or not, in the built-in detection, the `suspicious-term` flags and the
  execution `suspicious-command` flags.
- Event messages rendered from a manifest or catalog show FormatMessage line breaks and tabs (`%n`, `%t`, `%r`) as spaces
  and drop printf formats (`%1!s!`), instead of printing them as text.
- EventData values from an XML event export keep their leading and trailing spaces, as the EVTX reader does, so a file
  name ending in a space is shown as recorded.
- The cloud API check "responses are hashed, or dry run" fails a live collection in which no request returned a response.
- Slop-audit fixes (2026-12-25), each with a regression test:
  - Shell shortcuts (`shell-shortcut`) no longer cite `artifact_type:recent-shortcut` in their uplift `source_refs`.
  - A registry hive string pivot reports `string_limit_reached` when the 250-string cap was hit, also when a filtered
    password was among them. Deleted-cell rows describe the whole-hive cell walk instead of the old 16 MiB / 500-record
    scanner (`large_data_controls.reader`, limits `null`). `.reg` exports disclose their depth row caps, key budget,
    oversized values and decoder errors in the registry summary (`reg_export_depth`).
  - `Windows.edb` inventory rows carry `modified_at` as ISO text instead of epoch seconds.
  - `benchmark --root` computes records per second and stress guidance from the files under the root
    (`metrics.evidence_file_count`), not from `--file-count`.
  - The custody validation plan's `external_blocker_catalog` lists custody blockers, not the source-provenance list.
    The audit-chain plan marks database append-only protection ready when the `audit_event` triggers exist.
  - A case catalog run record keeps `output_dir` when the summary has no `outputs.summary`. Intake rows with an empty
    staged or original path no longer raise contamination warnings about the working directory. A validation warning
    with a lone surrogate no longer fails the warning manifest hash.
  - KakaoTalk local media signatures read 16 bytes instead of the whole file; two different userdirs no longer pick
    the first one silently: the error names both accounts and asks for `--userdir`. A ZIP NSRL RDS feed is counted in
    the files-stage known-good profile.
  - The files scan's top-level #77 gate is the duplicate assessment's own gate, as on resume. The silent-failure
    detector is part of the review workflow stage. Streaming-parser rows read the extract step counts.
  - Review carryover opens case DBs on Windows network shares (`file:////server/share` URIs). The email
    deleted-folder rule uses the acquisition time the run's case DB records when run as an analysis.
    `summarize-smoke.py` fails a damaged smoke JSON check instead of crashing before writing the summary.
  - EVTX chunk header checksums cover bytes 0-120 and 128-512 as the format defines; intact chunks read `matched`
    instead of `present-unmatched-or-algorithm-variant` and no longer raise `evtx-chunk-checksum-unmatched`. Fully
    decoded live records are no longer `validation_required` with the `native-record-validation-required` blocker. A
    JSON export holding one event object under `events` gives that event, and a catalog provider named `Any` applies
    only to that provider (no wildcard).
  - Volatility netscan rows with an IPv6 loopback or unspecified address (`::`, `::1`, `[::1]:443`) are local, not
    `external-network-connection`.
  - Manifest hashes change for newly written rows: the iOS backup parser manifest's `backup_scope.risk_flag_counts`
    holds the scope profile's counts (it was always `{}`), and the cloud export import manifest's
    `provider_strategy.expected_source_pivots` / `source_scope_blockers` hold the strategy profile's pivots and
    blockers (they were always `[]`).
  - The Prefetch execution depth manifest counts every referenced path, not the 200 kept inline. The SRUM database
    row discloses how many row candidates it emits (`native_srum_row_candidates_emitted`, at most 20) and whether it
    left some out (`native_srum_row_candidates_truncated`).
  - `GET /api/runs` names the evidence system's IANA time zone (`evidence_timezone`) when the registry zone name is a
    known Windows zone (the map now covers the common CLDR names), and the console uses it as the default display zone
    and for the CSV "가정: 증거 시간대" column. An unknown name leaves the default at local time; no fixed offset that
    ignores daylight saving is guessed. The paginated `bounded_dom_window_contract` checks the 1000-row page limit, and
    a thumbnail whose cache write fails no longer leaves a `.tmp` file in the output's thumbs folder.
  - Console: AXIOM-preset analysis grids keep their catalogue family columns (타임스탬프 불일치 and others); a
    `Windows.edb` page candidate without candidates is titled by its file; plan polls send the console session
    header; a 404 from `/analyses` shows the server's reason instead of "이 서버는 분석 작업을 지원하지 않습니다";
    the viewer window follows tag and verdict changes of its row; a timeline event's source record is reloaded after
    a re-import; a confirmation that cannot be shown cancels 모두 취소 / 런 취소; Home and End work in the row menu;
    the case picker reads 일부 완료 for a partial run; a digest copy that failed says so. The never-sent
    "손상된 지표 n개 제외" notice is gone.
- Mobile exports: the message id, reaction and media reference of a row no longer change from run to run. A row with
  both a guid and a ROWID takes the guid, and a Telegram message with a file and a thumbnail takes the file. Before,
  the choice depended on the process hash seed, so `message_id`, `media_reference`, their SHA-256 values, the media
  links and the sealed manifests could differ between runs of the same evidence.
- Telegram Desktop messages with a link, mention or formatting have their plain text as `message_text` (and in its
  preview and SHA-256), not the JSON of the export's `text` array.
- Mobile timeline: a message id repeated in another conversation no longer takes that conversation's media link status
  (links are matched on conversation and message id; each link row now also carries `conversation_id`), and messages
  past the 100-link cap show `not-evaluated-link-cap` instead of `unresolved-candidate`.
- Mobile exports cut by the per-source row cap are marked `coverage_status: partial`, warn how many rows were not
  processed, and set `truncated_by_row_cap` only when rows were actually dropped. Rows that were merely not classified
  no longer count as a cap truncation, and dropped rows are no longer reported as unclassified.
- `kakaotalk-decrypt` tries every stored `dev_id` pragma of a `.reg` export or hive, not only the first; a current
  `dev_id` listed after an older one was skipped and the database reported as not decrypted.
- `kakaotalk-decrypt --write-decrypted` names each decrypted database after its path under the input folder, so
  `chatLogs_<id>.edb` files of two accounts or profiles no longer overwrite each other.
- `kakaotalk-collect-windows` lists files it could not copy (for example locked ones) in `collection_metadata.json`
  and the result (`copy_failures`, `copy_failure_count`) and reports `collected-partial` instead of `collected`.
- The Windows profile inferred for the KakaoTalk users folder keeps non-ASCII names: `C:\Users\Kim민수` is no longer
  read as `C:\Users\Kim`, and a fully Korean profile name is found.
- Mail viewer and attachment citation: an attachment of an EML, MSG or MBOX message longer than the 5 MiB parse limit
  (or past the 25 MiB MBOX read limit) no longer gets the size and SHA-256 of the cut part. The citation package
  (`source-email-attachment`) reads the message whole, as the download does, so its size, hashes, citation and proof
  manifest describe the whole attachment; a rebuilt MSG item takes the size and SHA-256 stored for the attachment.
  When neither is possible it gives no size or hash and marks the attachment `hash_basis: truncated-preview`,
  `truncated: true`. The viewer's attachment row is marked the same way.
- Media preview and cue citations (`source-media-cue`) hash the media file and its transcript sidecar from a fresh read,
  as hex citations do; the metadata-keyed hash cache gave the old hash for a same-size rewrite whose mtime was restored.
- Timeline of an image run (E01, raw, virtual disk, ISO/DMG/WIM, mounted image): the plausibility upper bound is the
  run start, not the newest extracted file's modified time. A file copied onto the volume keeps its old modified time,
  so its `$SI`/`$FN` created and changed times and USN records of the copy day were excluded as
  `after-acquisition-plus-1d`. Folder and live inputs keep the `acquisition` bound.
- VHD/VHDX/VMDK runs report files their extraction left out (no space, file limit): the image-extract task and the plan
  are `partial`, the source record has `extraction_left_out` and `extraction_reading_notes`, and the audit reads the
  raw extraction's manifest. The requested partition (`e01_partition_start_sector`) and the extraction progress now
  reach the raw extraction of a virtual disk; the partition was chosen automatically.
- macOS memory cap: the check reads the process's current resident size (`task_info`), not `ru_maxrss`, the
  process-lifetime peak; one heavy run in the web server made every later run fail the cap at `prepare`. When the
  current size cannot be read, the check counts 0 and does not stop the run.
- API carve: a signature kind no longer checked in a source after 2,000 structural rejections is listed in
  `rejection_capped_kinds` (kind -> number of sources), and `search_coverage` is `partial`.
- Console carve card and pane: a signature carve that hit the candidate cap, searched files only in part, could not
  read files, or stopped checking a kind after too many structural rejections says so (`후보 상한 도달(N건)` with
  `소스 파일 X개 중 Y개만 스캔` when files were left, `일부만 스캔: 파일 n개`, `읽지 못한 파일 n개`,
  `검증 실패가 많아 도중에 검사를 멈춘 종류: jpeg(소스 3개)`) instead of a bare `완료 · N건`.
- 보고 checklist `해시 대조 안 된 증거` reads the run's own seal, as the top-bar seal does: a run linked by force to
  evidence at another path, or whose evidence the case cannot name, reads `미검증` with the reason, and only the run's
  evidence is counted (not every evidence item of the case).
- `케이스 없이 바로 처리`: a second 실행 or Enter while the output-folder check is still out no longer starts a second
  run; the button is inert with `처리 중입니다`.
- 처리 panel and page `소요`: a run's duration ends at `completed_at`; a retry touched `updated_at`, so a 5-minute run
  read hours afterwards.
- Keyboard: inside a typing field (text input, textarea, contenteditable) Ctrl+Shift+V (⌘⇧V, plain-text paste) and,
  on macOS, Option+arrows (word jump) stay with the field, also inside the viewer (note, find, hex and archive
  fields); they no longer pop the viewer out or move viewer history. Windows/Linux Alt+arrows and keys on a checkbox
  or select keep their commands.
- Case wizard step 2: 다음 checks again an evidence path whose check failed or came back register-only (an unplugged
  drive, a transient read error); the wizard no longer stays stuck until the path is edited.
- Viewer window citations: a failed processing-snapshot read (other than 404) no longer caches "no case"; the copy
  fails with the error and the next copy retries, so later citations keep their `사건=` / `증거=` prefix.
- Review board marks in the case report, the submission manifest and the reviewer bundle carry the mark's own time as
  `review.reviewed_at` and review history time, not the report's generation time; a repeated
  `GET /api/runs/{id}/submission-manifest` now reuses the first manifest and its audit record.
- A row decided both in `rapidtriage-case.json` (the fallback while the case DB was unavailable) and on the review board
  appears once. The verdict and its author follow the last verdict change. Report inclusion and the note each
  follow their own last edit; a tag stays until it is taken off. Excluding the row takes it out of the report.
  Changing inclusion alone preserves the verdict and its reasons.
- Run validation package: the review section counts the case-DB marks of the review board with the case-JSON bookmarks
  (a board-only run read 0 items and "case review file has not been created"), and `bookmark_ids` lists the bookmark
  ids instead of empty strings.
- Windows Firefox profile with history but no downloads: the profile summary is the `browser-history-downloads`
  aggregate, so each visit is on the timeline once, not twice, and the history grid has no extra row without a URL.
- Browser `query_hint` (history rows, `internet_usage`, AI `prompt_hint`) decodes the URL once: a search for `c++`
  reads `c++`, not `c  `.
- Browser AI-usage detection takes a service name (ChatGPT, Claude, Perplexity, Copilot) from the address host or path
  only; a page title or search query such as "Claude Monet - Wikipedia" is no longer reported as AI use.
- E-mail header flags (`email.spf_fail`, `dkim_fail`, `dmarc_fail`, `reply_to_differs`, `returnpath_from_mismatch`,
  `date_vs_received_skew`) now fire on EML, EMLX, MBOX, maildir and Google Takeout mail: those rows carry `reply_to`,
  `return_path`, `authentication_results` and `received` like PST rows (Takeout rows only when the message has them).
  Before, the rules read empty values and the mail looked checked and clean.
- "File missing" flags (`execution.deleted_executable`, `lnk.target_missing`, `browser.dl_missing_file`, the missing
  branch of `accounts.wer_anomaly`) read the file listing by its path under the scan root. When the evidence sat under
  the examiner's own `Users` folder (`C:\Users\analyst\cases\…`) every listed path started at that folder and the
  flags never fired.
- `media.live_photo_orphan` compares a HEIC with the listing by its full path and only needs a complete listing, so a
  phone-only extraction (`…\private\var\mobile\Media\DCIM\…`) without a `Windows`/`Users` folder is checked too.
- `accounts.task_suspicious` no longer flags Windows' own tasks: a ProgramData path (Defender's `MpCmdRun.exe`) is not
  a reason, as in the other persistence rules, and a System32 LOLBin under `\Microsoft\Windows\` (Autochk `Proxy`,
  `StartupAppTask`) is not either when the DLL it loads is a bare name or under Windows/Program Files. A DLL in
  ProgramData, a user folder or a UNC share is still flagged.
- `email.deleted_folder_recent` counts Thunderbird messages expunged in place or deleted in the Gloda index, and
  measures Thunderbird Trash against the newest mail of the account, not of the Trash file.
- `accounts.profile_anomaly` no longer flags every Windows XP profile: `%SystemDrive%\…` paths are read as drive C.
- `antiforensics.hosts_security_block` matches F-Secure and WithSecure domains (`update.f-secure.com`).
- `email.attach_ext_mime_mismatch` no longer calls a password-protected `.docx`/`.xlsx`/`.pptx` (an OLE container)
  disguised.
- `cross-tool-validate` compares every record key of both outputs. Only the first 5,000 sorted keys were compared, so
  records missing past that point (all USN records behind the MFT ones) passed with an overlap of 1.0; the report
  still lists 5,000 keys and says `keys_truncated`.
- `cross-tool-validate` reads a run's `artifacts_<kind>.json` from its JSONL records with the per-type profiles
  expanded, not the 200-row preview. A JSONL records file given on its own is refused: its shared fields live in the
  JSON file.
- `cross-tool-validate` against an MFTECmd `$MFT` export: the parent reference is compared by its record number
  (MFTECmd's `ParentEntryNumber`), the MFT timestamp with `LastModified0x10` (RapidTriage's `$SI` modified time, not
  `Created0x10`), and MFT/USN timestamps by instant, so `…05.123456+00:00` equals MFTECmd's `…05.1234567`. USN rows
  are no longer indexed as MFT records.
- `cross-tool-validate --source-evidence <dir>` hashes each file in 1 MiB chunks instead of reading it whole.
- Timeline: a row whose two times fall on the same instant (created == modified) is listed and counted once in the
  merged event's `also_in`.
- `compare --review-note ""` keeps its place: the next note goes on the next comparison, not on this one.
- Indicators: `sources_truncated_indicator_count` counts only indicators whose source list the cap actually cut; the
  same value twice in one field is not.
- SetupAPI USB rows come from device instance IDs only: the hardware and
  compatible IDs a section searched for (`usbstor\gendisk`, `usbstor\disk`,
  `usb\vid_0781&pid_5567&rev_0100`) were each made a phantom
  `usb-setupapi-device` with no serial, inflating `device_count` and the USB
  connect actions.
- Archived SetupAPI logs (`setupapi.dev.YYYYMMDD_HHMMSS.log`) are read, and a
  device's `first_install_at`/`install_at` span every log of its INF folder,
  so a first install that only an archived log holds is no longer reported as
  the later reinstall. **Output change:** device rows are emitted after the
  folder's log summaries, point at the log holding the first install, and
  carry `setupapi_logs`.
- `jumplist-entry` rows carry the AppID resolution of their container
  (`application_name`, `application_path`, `application_name_status`,
  `application_name_basis` and the path-candidate keys), so the app-name
  column, report draft and user activity no longer fall back to the hash.
- A quoted task `<Command>` (`"C:\Windows\System32\schtasks.exe"`) gets its
  `task-lolbin:` flag and `command_uses_lolbin: true`.
- Volatility 2 `--output=json` exports (`{"columns": [...], "rows": [[...]]}`)
  give one row per entry instead of none; a row whose cell count differs from
  the columns is reported as a failed-source problem.
- Volatility 3 tree output (`pstree`, JSON and JSONL) is flattened depth first
  from `__children`, so every child process is a `memory-process` row.
  **Output change:** `raw` no longer carries `__children`.
- Memory netscan locality parses the whole value as an address before
  splitting a `:port`, and loopback and link-local count as local: IPv6
  listeners (`::`, `::1`, `fe80::…`) are no longer `external-network-connection`.
- Volatility 3 netscan rows take `process_name` from `Owner` (so `process_key`
  matches pslist) and append `LocalPort`/`ForeignPort` to the addresses.
- The bounded memory dump scan keeps searching for BitLocker recovery keys,
  in 8 reserved pivot slots, after the 80-pivot limit, and `scan_ranges` /
  `scan_truncated` / `bounded-scan-truncated` describe the bytes searched for
  every indicator type instead of the planned ranges. **Output change:** new
  `bitlocker_key_scan_ranges`.
- `.bin` files are memory-dump candidates only when a name hint is a whole word
  of the name, CamelCase words included (`ram.bin`, `memorydump.bin`,
  `PhysicalMemory.bin`, `CrashDump.bin`), no longer `program.bin`,
  `parameters.bin` or `telegram_cache.bin`.
- macOS login/background item bookmarks on another volume no longer double the
  mount point (`/Volumes/Tools/Volumes/Tools/Agent.app`): bookmark tag 0x1004
  already holds the path from the file system root.
- `dashcam-rename --strict-ocr` (and `dashcam-ingest --strict-ocr`, "Strict OCR" in the window) reads the
  on-screen time of clips that carry container metadata or a dated name, instead of skipping every one of them.
- `dashcam-rename` keeps a correctly named clip (`20260101_101010.mp4`) instead of renaming it to `-1` against itself.
- Ingesting the same card twice on one day no longer adds every renamed clip again as `…-1.mp4`: a copy whose
  bytes the roll-in folder already holds under the renamer's name (by `ingest_audit_*.csv`) is removed after rsync.
- `dashcam-report` writes the `overlay_start` row for clips with a date in the name, writes file times with their
  UTC offset and orders the timeline by instant, not by text (UTC metadata sorted before earlier local file times).
- `dashcam-stt` names transcripts and kept WAVs by the path below `--dir`, so two cards' `DCIM/0001.mp4` no
  longer overwrite each other's transcript. **Output change:** outputs sit in the matching subfolders and kept
  WAVs are named `<video name>.wav`.
- Evidence is no longer hard-linked (a link changed its link count and ctime). `kakaotalk_zip_to_report.py` copies a
  single evidence file; one over the 512 MiB copy limit stops with "was NOT analyzed" and the advice to pass its
  folder, instead of an empty report.
- `source-read --json` and `source-search --json` print only the JSON; the "Saved …" lines are text-mode only.
- The start scripts run `doctor --strict`, so an error-level doctor result stops them before the web server starts.
- Ctrl+C during a run's output check (before its progress exists) is applied once the run starts, instead of
  printing the cancel message and running to the end.
- `files --modified-after`/`--modified-before` no longer stops with a `TypeError` on an exFAT file whose modified
  time records a UTC offset while another of its times does not; that time is compared by its instant.
- A GPS fix whose GPSTimeStamp seconds carry a fraction (`4752/100`) reaches the timeline as a `gps-fix` event
  instead of being counted unparseable.
- A stem-only translation sidecar (`IMG_0001.en.txt`) is no longer given to an image while another image shares its
  stem (`IMG_0001.JPG` and `IMG_0001.HEIC`), as for OCR text; a stem-only transcript, codec JSON or poster
  (`clip.srt`) is no longer given to a clip while another clip of the same kind shares its stem (`clip.mp4` and
  `clip.mov`). **Output change:** such rows have no sidecar.
- Google Takeout Photos sidecars (`IMG_0001.jpg.json`) become `cloud-file` rows that keep their raw
  `photoTakenTime`, `creationTime` and `geoData*`, so `cloud.taken_vs_creation_gap` and `cloud.json_exif_gps_mismatch`
  can fire on real Takeouts.
- Files stored under Takeout `Drive/` or Apple `iCloud Drive/` become rows only by an audit-log schema or Drive file
  keys (`mimeType`, `webViewLink`, …): a user's `products.csv` is no longer read as Google Drive files, and a user ZIP
  there no longer inherits the export scope.
- Google Docs stubs (`.gdoc` …) of several users carry each user's own `user_profile` and folder, with one inventory
  row per user, instead of the first user's.
- A `.json` outside every export root is judged by its first 64 KiB and read whole only when that head shows an
  audit-log schema, so a multi-GB app dump is no longer loaded into memory.
- OneDrive `UnshareItem` log records and Dropbox `unshare` events are reported as `unshare` (공유 해제), not as a share.
- The cloud file flag `reviewable-document-or-archive` is set when the file name or the URL path ends in `.zip`,
  `.pdf` …, not only when the joined "name URL" text does.
- Takeout location E7 values above 1,800,000,000 (negative values written as unsigned 32-bit integers) are read as
  negative coordinates instead of impossible ones (`425.21…`).
- `cloud-collect` sends a JSON object or list request body with `Content-Type: application/json` when the manifest
  names none; urllib labelled it form-urlencoded and JSON APIs refused it.
- Source search inside a ZIP member (console `source-search` and CLI) and the CLI `source-read`/`source-search` of
  plain-text files (`.txt`, `.log`, `.ini`, `.ps1` …) mask BitLocker recovery passwords, private keys and saved
  passwords as the source preview does; a hit inside a masked secret shows a placeholder instead of its context.
- An unpaired UTF-16 surrogate in an HWP paragraph (a carved or cut record) becomes U+FFFD and no longer swallows the
  next character; the case DB stores document titles and bodies with lone surrogates as plain text, so the parallel
  index workers no longer fail on them.
- Hancom Cell/Show files in the old OLE format are read by unified search, the source viewer and the search index
  instead of failing with `BadZipFile`.
- RTF text leaves out pictures, embedded objects and starred groups the reader does not know (Word's theme data,
  data store, latent styles, font PANOSE numbers), so hex blobs and style names no longer give false keyword hits.
- A `.docx`/`.xlsx`/`.pptx`/`.odt`/`.hwpx` that is an OLE file is reported encrypted only when it holds
  `EncryptionInfo`/`EncryptedPackage`; otherwise the Word, Excel, PowerPoint or HWP document it holds is read. A ZIP
  file named `.doc`/`.xls`/`.ppt`/`.hwp` is read as OOXML/HWPX. **Output change:** such files get text and status.
- The docs stage and the case DB read a PDF the native reader refuses (bytes before the header, no page object) with
  the same string scan as unified search and the viewer; a file without a header in its first 1,024 bytes is read by
  neither.
- A file attached to a mail as `text/plain` (`WinSCP.ini`) is masked by its own name, as an attachment of another
  type is.
- ODT/ODS/ODP text that follows an inline element (`<text:span>`, a link) inside a paragraph is no longer dropped.
- A verdict on an IOC row of a filtered list (`q`/유형) goes to that indicator: rows keep their `record_index`
  locator instead of their page position, which named another indicator.
- The grid row menu's verdict acts on the selection its heading names (선택 n건 · m건 숨김); a filter that hid all but
  one ticked row no longer sent the verdict to the viewer's row.
- Shift-click over pages not yet loaded loads and selects the whole span, as Shift+End does, instead of only the
  loaded pages. The 5,000-row cap of a Shift range applies only when more than 5,000 rows still have to be loaded:
  a span of rows already in memory is selected whole, with no "범위가 커서" announcement.
- "다음 페이지 불러오기" after a jump to the end loads the lowest missing page; it did nothing once the loaded pages
  had a gap.
- R/X/I/B in the viewer window marks the row it shows, not the rows ticked in the main grid.
- A viewer verdict button no longer stays pressed after the row's verdict changes (X, Z); pressing it then cleared
  the new verdict.
- The SQLite viewer says when a table has more columns than the first 12 it shows.
- A hex block that failed to load is requested again on the next scroll instead of showing 읽기 실패 until remount.
- A ZIP listing with repeated member names keeps every row (rows no longer share a React key).
- SrumECmd SRUM exports name the program from `ExeInfo` and the network from `ProfileName`; `app_id` held the
  numeric `AppId` index (e.g. 301), so the program path was empty and `execution.srum_bulk_upload` flagged large
  uploads of allowed apps such as OneDrive.
- Sysmon 1 `ParentImage` fills `parent_process_name` and Sysmon 11/23 `TargetFilename` fills `local_file`.
- PowerShell 7 (`PowerShellCore`, by name or provider GUID) 4103/4104 events are module and script block events:
  they get the high-value flag and the encoded-PowerShell and shadow-copy-deletion rules.
- The execution summary counts hive-decoded BAM rows (`bam-schema-entry`) as corroborating, like `.reg` BAM rows,
  and no longer counts a `.reg` row and a hive row of the same artifact as two signals.
- An evidence hash whose worker ended without recording a result (shown as 해시 계산 중단됨) can be started again;
  the request answered 409 until the server restarted.
- Evidence created by linking a finished run over a split E01/RAW image stores the size of every segment, as
  registering the same path does, not the first file's.
- The case report names the part file of a split RAW registration hash and says it is that part's value, not the
  whole image's.
- One damaged message or a read error in a Thunderbird mbox no longer drops the whole folder: each message that the
  mail parser rejects gets its own parse-error row, rows read before an I/O error are kept, and a message ID hides its
  Gloda index-only row only once that message's rows were kept.
- The Thunderbird mbox reader reads in 64 KiB pieces, so a long run without a newline (crash NUL blocks) no longer
  lands in memory in one piece past the per-file read cap.
- Attachments of Outlook appointments read from a PST/OST carry the appointment start as `message_date` and the
  `deleted-folder` state of a Deleted Items copy; both were empty.
- The PST/OST/MSG `thread_id` is the 22-byte header block of the conversation index (hex), shared by every message of a
  conversation, in the built-in reader and in readpst rows (whose base64 `Thread-Index` is decoded to the same form);
  the whole index is kept in `conversation_index`. pffexport rows use the text of its header block.
- Source search on a case DB whose FTS vocabulary passes the 32M-character cache cap finds rows with terms the scan
  folds differently than FTS5 (`Straße` for `/strasse`); the irregular-term list stopped at the cap, so a keyword
  after a separator silently missed them.
- Search index hits with 대소문자 구분 (or a non-A–Z letter such as `é`) center the snippet, highlight and matched
  attachment on the occurrence the search matched; they used a Unicode case-insensitive match, so a mail could show
  its body's `Invoice` and its subject instead of the attachment that held `invoice`.
- A search index row whose fields pass 16K characters (an mbox listing thousands of attachments) drops whole fields
  instead of cutting the JSON, which lost every field of the hit (kind, original path, attachments).
- Logon sessions keep account domains, SIDs and logon IDs distinct and isolate recovered events.
- Windows registry export readers discover every capitalization of .reg.
- Recent folders recognize Jump List extensions regardless of case.
- Conflicting shortcut and DestList paths stay visible and timed activity follows the DestList path.
- Chromium profiles read both cookie databases independently.
- SRUM usage retains counters and conflicting live identities without assigning a single owner.
- Recycle Bin payload matching avoids expanded letters and reports ambiguous names.
- Prefetch executable names retain spaces before path matching.
- Shell Link paths retain spaces in Unicode and ANSI components.
- Forwarded Security events retain their provider GUID for logon correlation.
- Sessions with only privilege or reconnect events no longer imply a logoff.
- Scheduled tasks read registration and execution fields only from their schema locations.
- Chromium profile activity uses the timestamp range for Unix seconds and WebKit microseconds.
- Firefox downloads keep the page title separate from a missing filename.
- Firefox downloads with an unset end time retain their observed start.
- Chromium downloads survive unreadable URL chains and identify origins by a unique index zero.
- Browser flags distinguish numeric zero and one from missing or invalid values.
- Incomplete SNSS files retain decoded tabs and report the unread offset and reason.
- Registry exports distinguish deletion directives from quoted hyphens and retain deletion metadata.
- Registry exports use native Run locations and exclude RunOnceEx section metadata from commands.
- Exported registry strings and expandable strings decode for activity and persistence while retaining their literals.
- Typed URL timestamps join the matching exported user key and value name without creating extra addresses.
- Amcache exports share native program identifiers, numbered values and partial hash scope notes.
- Missing Amcache driver and device flags remain unknown.
- SRUM exports preserve user SIDs alongside names and skip blank application aliases.
- SRUM rows with empty counters use the available column family and disclose ambiguous schemas.
- Recycle Bin metadata reports invalid paths and deletion times as partial and preserves raw values.
- Prefetch header and reference comparisons count UTF-16 units, including supplementary characters.
- Prefetch reports damaged filename metrics by index and keeps independently readable references.
- Shell Links append a same-named child when the base ends in a separator.
- Shell Links disclose invalid UTF-16 path bytes and withhold damaged target candidates.
- Jump List activity recognizes the folder attribute of matching Shell Links.
- Scheduled task namespace checks match the complete Windows directory name.
- Registry activity reserves MRU order values only in keys that use those lists.
- Recycle Bin indexes outside SID folders no longer use the bin name as an account hint.
- A logon and its logoff of one SID stay one session when the records write the domain differently, and Event Viewer exports with the provider's display name keep their sessions.
- A `.reg` export of a loaded hive or of the 32-bit view keeps its autorun commands, `REGEDIT4` strings decode in the ANSI code page, a history key without values keeps its row, and deletion lines name no account.
- Jump List entries written through a mapped drive, a `\\?\` prefix or an 8.3 name are not marked as conflicting, one unreadable Jump List folder leaves the other one read, and a shortcut path with a damaged letter shows it as U+FFFD instead of losing the path.
- A deleted file or a loaded file with a lone surrogate in its name keeps its path, with U+FFFD for the unit, and a Prefetch header that ends inside a surrogate pair still finds its program.
- SRUM rows without a value keep their row type, a repeated SRUM identity in another letter case is no conflict, and a blank user name gives way to the SID.
- A cookie database without `has_expires` tells session cookies by their expiry, a repeated first download address stays the origin, and KakaoTalk key lookup reads `.REG` exports too.
- Phone messages and contacts follow declared keys and retain ambiguous references separately.
- Read partitioned chat logs and exclude auxiliary tables without message identity.
- Separate incoming senders from recipients and conversation titles.
- Withhold historical WAL mappings before a checkpointed schema can be verified.
- Keep null primary keys when SQLite stores the key in a separate index.
- Distinguish declared columns from hidden row numbers and require independent content in WAL comparisons.
- Read the first trusted CSV field consistently with or without a UTF-8 BOM.
- Validate compressed mailbox lengths against envelope boundaries during the sequential digest pass.
- Keep author and submitting agent addresses separate when reading stored mail.
- Preserve impossible numeric mail zones as written and leave the wall clock unzoned.
- Decode transferred message attachments for summaries while hashing the stored bytes.
- Use populated mobile fields for classification while retaining zero, false and partial messages.
- Preserve duplicate mobile CSV cells under distinct column positions before normalization.
- Carry export context into nested records and flatten formatted message text once.
- Group and cite message authors by service and sender ID when available.
- Prefer explicit call and contact filenames over conflicting parent folders.
- Identify message services from declared application and source metadata before participant addresses.
- Prefer the original photo path to its thumbnail in message exports.
- Count a known SMS counterpart once without inferring a sender or recipient.
- Compare equivalent date and timestamp columns before accepting a less precise mobile time.
- Read chat rows by an unshadowed SQLite row number or order by primary key when unavailable.
- Preserve zero as chat text and include it in the body digest.
- Report the full attachment count and omissions in chat previews.
- Require call event columns outside known history tables.
- Assemble multimedia message parts in stable sequence order.
- Measure complete message text before applying the preview cap and report truncation.
- Count all device tables and prioritize supported tables when the inspection cap is reached.
- Keep named files and contact cards separate from the multimedia message body.
- Map backup manifest columns by ASCII case-insensitive name.
- Require both tar end blocks and a complete compressed stream before marking a backup complete.
- Compare stored mailbox addresses before attributing a separate submitting agent.
- Parse stored mailbox syntax before quoting display names.
- Keep quoted angle brackets inside HTML attributes when extracting stored mail text.
- Consume escaped RTF fallback characters without dropping subsequent text.
- Report mail preview truncation only when normalized text exceeds the limit.
- Phone Link text messages with pictures keep the words typed on a slide whose part has a file name (`text_0.txt`); the
  text of attached files and contact cards is listed under `attachment_texts`.
- Phone Link parts, numbers and mail addresses follow the id column that both tables share; contacts stored twice both
  keep their numbers, and a sent group message keeps every recipient of its conversation.
- KakaoTalk PC databases whose messages are only in a renamed or backup table are read again; room lists and notices
  add no second copy of a message.
- A repeated column of a phone export takes its last filled cell, and every cell stays under its column number.
- A quoted message, company or phone line inside an exported record is no record of its own; a wrapped record in a list or a
  JSONL file is read.
- Calls with an empty duration stay calls, and the chat app is again read from any column that is no text, name or file.
- A phone export with a day in `Date` and the exact time in `Sent` keeps the exact time.
- Telegram accounts show their display names and the phone number of the contact with the same account id.
- SQLite write-ahead log rows from before a checkpoint keep their table when the log only shows the database growing.
- Outlook mail without a stored internet address keeps the Exchange address of its author.
- Attribute values with `>` are left out of the text of EML files and of the search text too, and a lone quote inside a tag no
  longer hides the text behind it.
- Mails attached in Base64 or quoted-printable form are searchable and list their attachments in the mail view; those that
  only name the encoding are read as stored.
- Resolve inventory and archive review citations by exact path before unique folded matches.
- Use verdict provenance and decision history when merging review marks for submission.
- Check archived documents against the recorded container size and digests.
- Separate wall clocks from instants and exclude day-only records from upload windows.
- Exclude date-only observations from UTC normalization and clock ranges.
- Distinguish messages and downloads by source row or input position in timelines.
- Recheck both comparison inputs and label historical findings when evidence changes or cannot be verified.
- Preserve indicator source paths and say in the report when the hashed file is one of several sources.
- Cite individual document paths from stored candidate locators in document-only cases.
- Search combined Unicode folds and disclose bounded scans for short or capped variants.
- Preserve calendar dates and day precision across file and document events.
- Match timeline rules by known time zones and exact 100 ns bounds. A recorded day matches only when all of it is within the bounds.
- Keep URL paths, queries and fragments case-sensitive in deduplication and exact feed matches. A feed entry that differs only in letter case is reported as such a match.
- Recognize IPv6 fields and validate bracketed addresses with optional ports.
- Count cloud rows without an account per source folder and disclose them.
- Identify cloud objects by case-sensitive source ID before file paths and names.
- Evaluate deletion flags independently of journal origin in message triage.
- Compare strictly increasing message IDs and disclose conflicting copy timestamps.
- Tell apart saved phone numbers whose stated country codes differ.
- Show archive member paths in reviewer summaries and retain them in both exhibit lists.
- Selection CSV stops if the active run or its evidence paths change during export.
- Local verdicts and tags keep the reviewer shown when the write started, including after changes in another window.
- File CSV exports keep fractional seconds on file system, NTFS and acquisition copy times.
- Saved date ranges cover the whole UTC end date and a start inside the last minute or second stays in place.
- Matched documents retain extraction status and unindexed attachment warnings without changing result citations or previews.
- Extension filters match canonically equivalent Unicode names while leaving original file paths untouched.
- Case intake rejects duplicate folders and never reuses another draft’s evidence citation on conflict.
- Column filters include both occurrences of a repeated local minute and exclude intervening clock readings.
- Time ranges label both ends across a change in UTC offset.
- Saved conditions keep distinct long paths, column scopes and list values that contain commas.
- Document exports and report drafts list the count, names and reasons for unindexed attachments.
- `check-rapidtriage.bat` and `build-release.py --verify` fail when the list of file hashes is empty; the former also
  names a cut-off list.
- Documents of one kind are listed by the instant the evidence records: offsets and fractions of a second count, and a
  document that has only the time of the acquisition copy comes after those with a time of the evidence.
- The quick filter of the document list finds a mail by its title and by the names of attachments that were not read.
- A folder cannot be imported while a queued or running job writes into it (409). The import made the earlier run serve
  the rows of the unfinished one.
- When a re-run stops after it replaced some results, the earlier run no longer opens those files, also after a restart:
  a citation could show the row of another document. Results that were not replaced still open.
- Standalone RAW and EWF recovery checks the bytes of every source part before reusing an extraction; an image over 32 GB is identified by its change time.
- Sleuth Kit recovery checkpoints verify files beyond the manifest limits and reject incomplete byte coverage.
- VSS blocks follow their recorded extraction root when a stage moves and stay out of sibling folders.
- USN rename pairing compares the full file ID, including all 128 bits in version 3.
- A single delivered file cannot satisfy two distinct paths in the same audit record.
- Office carving reads UTF-16 content types and reports unreadable ones.
- ISO listings and extracted discs remove only numeric file versions from names; listings also retain the original identifiers.
- Deleted NTFS copies keep their source record and times across duplicate names and output renames.
- Explicit RAW part lists stop before ambiguous offsets and name the omitted parts.
- A file of an earlier acquisition behind the last segment of a complete EWF image is named and left out of reading, acquisition errors and container hashes.
- A lone EWF part that expects a continuation no longer counts as a full preflight hash.
- VSS store fields respect both the declared information size and the block boundary.
- VSS headers from the same volume retain different catalog locations.
- USN rename candidates require distinct records, exclude the summary written at close and pair a second rename made before the close.
- MFT timestamp checks stay inconclusive when the journal has no readable records.
- NTFS path reconstruction rejects file parents and treats non-root self references as cycles in USN and MFT rows.
- USN timeline events preserve the original 100 ns FILETIME ticks.
- Resuming extraction sets aside folders containing copies absent from their manifests.
- ZIP carving consults the central directory for long member lists and streamed stored documents.
- WAV carving follows padded chunks to the format record throughout the bounded window.
- PNG carving skips embedded images inside chunks when locating the outer IEND.
- Mail carving recognizes mixed-case headers with optional whitespace even immediately after an empty body.
- Document collection reads duplicate ZIP member names by verified ordinal while name-only reads remain ambiguous.
- Malformed EGG filename metadata leaves preceding entries and their hashes in a partial listing.
- EGG entry CRC success requires full block coverage and matching file and block lengths.
- Deleted NTFS references and journal lookups follow the sequence wrap from 65535 to 1.
- EGG listings preserve 100 ns modification times while keeping whole-second timestamps compact.
- Run search indexes original document modification times and applies separate numeric offsets only to naive file times.
- Proximity queries check the full indexed text even after a thousand occurrences.
- Unreadable HWPX XML encodings stay local to the part and document warnings reach search results.
- HWP extraction retains readable text and reports incomplete record headers and payloads.
- Duplicate HWPX section numbers preserve each physical ZIP entry once and raise a warning.
- Run indexes without a case database include collected HWP preview hits with their original encryption status.
- Spreadsheet search preserves repeated cell values in order and separates omissions when expansion exceeds the budget.
- Word search separates moved source runs from current text and labels them in previews.
- Presentation search resolves internal slide relationships in declared order and flags unlisted parts.
- PDF resource names and references resolve hexadecimal escapes once for forms and fonts.
- PDF page streams carry pending operands across boundaries even without a text operator.
- Nested PDF graphics state saves and restores the selected font and size.
- OCR metadata follows the same image ownership checks as the sidecar text.
- Structured export fields retain short answers, dates and numeric turns regardless of storage noise heuristics.
- Anonymous transcript groups use the source document and container pointer so separate conversations cannot pair.
- Transcript replies follow explicit node parents before sequence and leave unresolved links unpaired.
- Structured exports retain each message location even when text prefixes or entire turns repeat.
- Export hashes and searchable text cover full messages while previews report truncation.
- Explicit message roles take precedence over author display names, which are kept separately.
- Case search combines repeated case-fold expansions and scans normalized text when the spelling budget fills.
- Case document lookup checks the trigram length of every spelling including ligatures.
- Case substring previews use original text positions after length-changing Unicode folds.
- Time filters finer than the millisecond index disclose boundary uncertainty and mark counts approximate.
- Proximity snippets and attachment citations start at the pair that passed the distance check.
- Mail attachment attribution compares normalized headings and returns the original file name.
- Word filters and highlights share ASCII letter matching with Unicode word boundaries.
- Guarded regular expressions widen uncertain windows before citing a later alternative as the first match.
- Unreadable HWPX section XML counts toward partial coverage and a surviving preview is identified separately.
- HWPX sections follow the package spine with numeric fallback for unlisted parts.
- HWPX encryption markers apply to their named parts so plain sections remain searchable.
- Word search and previews include each linked internal header once within document limits.
- PDF glyph names use their WinAnsi Unicode equivalents independent of reassigned character codes.
- PDF extraction identifies missing content stream references alongside unreadable streams.
- PDF page trees retain surviving siblings in declared order and warn about missing children.
- Text comparison recognizes BOM-less UTF-16 Korean with aligned whitespace after strict legacy decoders fail.
- Conversation titles stay separate from author names and message times require a message timestamp.
- Repeated export text uses distinct JSON pointers without assigning the first occurrence to every citation.
- OCR metadata accepts JSON byte-order marks and isolates invalid metadata to its own candidate.
- OCR queue and image review decode sidecars consistently, flag unreadable or empty text and try remaining candidates.
- Translation language hints use the associated OCR and only an explicit English suffix sets the target.
- Transcript replies pass tool and system turns to their question while wrapper times and titles stay with the message.
- Long vector drawings in a PDF page are read as fast as before while their graphics state and operands reach the next stream.
- Word footers are searched with the headers and encrypted HWPX part names compare without letter case.
- Index builds re-read only documents an older extraction found empty and name Hancom and PDF documents in their notices.
- Time bounds that split no millisecond stay exact, exclusions keep the rows of a split one and the result list shows no exact count for it.
- Documents copied out of an image take the modification time of the file list in the search index.
- Regular expression search keeps every row known to match and looks for the first match of the listed rows only.
- Case document lookup of ligature spellings reads only the documents that hold such a letter.
- An index of an older form says that document modification times can be missing.
- A page missing from a PDF is named in the reason shown with the document.

- ZIP previews and searches select the listed member even when slash and backslash names coexist.
- A mobile CSV message with an unclosed quote no longer swallows the messages after it: they are read as records of their
  own, and the source row names the line. Quotes left unescaped inside a text do not end the import.
- Contact exports retain unnamed rows with a phone number or email address.
- Mobile records in JSON keep the values of all columns whose names read as one, as tables do: each has a column of its
  own (`<name> column <number>`), and the last filled one counts.
- ZIP source previews and searches read CP949 and Unicode text and report incomplete decoding.
- Workbook search keeps readable sheets when other parts fail, reads every copy of a part that is in the file twice and
  says that the original is unresolved. A workbook without any readable part has the status `error`.
- ZIP downloads use the listed filename for CP949 members.
- A listed ZIP member containing a double colon opens by its full name.
- Blank file, media, URL and coordinate columns no longer change a contact into another record type.
- Whitespace-only contact fields give way to other name, phone and mail fields.
- A date-only Timestamp yields to a more precise Date or Time for the same mobile event.
- Workbook previews and search metadata identify missing sheet targets and count unresolved shared string cells.
- Excel cell previews restore carriage returns and literal escape sequences from exported workbooks.
- HTML documents and mail keep words split by inline tags or comments containing greater-than signs.
- HTML, DOCX and PDF reports preserve literal underscores in notes and excerpts while keeping form rows blank.

- Linux home records use the unique passwd account and list candidates for shared homes.
- Only zsh histories consume extended command timestamps.
- Read standalone FSEvents and distinguish system volumes from extracted homes.
- Check W3C column counts and recognize format changes in access logs.
- Include both cloud audit types on the timeline with their recorded time zones.
- Match request paths after one percent decode and preserve literal plus signs.
- Report unfinished CSV quotes and retain short export rows without attributing shifted fields.
- Probe long audit JSON records up to 8 MiB and retain each row’s schema and array position.
- Keep directory audit actions, activity times and initiator addresses.
- Carry the declared CRON_TZ through each crontab until it changes.
- Read dependency actions and numeric RPM names and preserve unversioned removal names.
- Preserve empty launchd arguments in their original positions.
- Cite the selected Safari visit or item and read SQLite columns regardless of ASCII case.
- Read Safari quarantine downloads independently and keep file and origin URLs distinct.
- Fill missing unified audit fields from AuditData while retaining outer values.
- Retain cloud audit principal names, subject identifiers and sign-in addresses.
- Count invalid request timestamps beyond the timeline sample limit.
- Preserve submicrosecond ISO fractions in cloud export timestamps.
- Apply unified log string precision in bytes and disclose incomplete UTF-8.
- Parse HTTP request lines and require request evidence in JSON and key-value logs.
- Read numbered access log rotations in server log folders.
- Keep the active firewall time format with each sampled entry.
- Exclude unknown address markers from request source counts.
- Respect integer zero and precision rules in unified log messages.
- The commands of `/root` keep the user root when a service account without a login shell, such as operator, has the same home.
- Commands that zsh wrote into another history file keep their time, and a package that YUM names without a version keeps its name.
- A quoted `CRON_TZ` name counts as the declaration of the time zone.
- Safari history, downloads and shell history of a macOS copy without `Users` stay when system folders lie beside them, and a partial copy of the system Library names the system as owner.
- A volume with only its Spotlight folder is listed too, and an FSEvents log without one readable event is reported.
- A stray quote in one CSV row no longer ends the reading of the file; rows that it joined are reported. A row that lacks only its last cells is read when an address or `AuditData` confirms its columns, and names the missing ones.
- CSV exports with carriage returns as line ends are found again.
- An audit row that lacks part of its schema is kept, and one later row cannot turn a Takeout activity file into mail.
- An audit file whose first row names its schema only after a long value is found, and sign-in rows are known by their category too.
- Web log lines with quoted or blank-holding browser names and a cut last line are read when their columns can still be told. Malformed requests keep their text.
- IIS writes a blank in a path as `+`; such a request is linked to its file again. A VPN login method is no web request, and dated and per-site access logs are read.
- Time checks of long web logs are as fast as before.
- A firewall log section without `#Time Format` no longer takes the one of the section before it.
- A negative precision in a unified log message no longer empties the text.

- Registry exports keep repeated typed URLs and attach times only to unambiguous key and value pairs.
- UserAssist reads partial user hives and recognisable binary Count records in exports of mounted hives.
- Scheduled tasks flag programs on personal desktops and check each action’s working directory before exempting relative scripts.
- Localized event log exports retain the seventh fractional digit of ISO times for ordering and session lengths.
- Missing account SIDs in event headers or payloads no longer split a logon from its logoff.
- Logons and logoffs with mixed time bases follow log record order. Durations use only comparable clocks.
- Event and SRUM exports join valid date and clock columns and keep clocks without a recorded zone local on the timeline.
- Search rows borrowing the last visit time share the unique matching visit on the timeline and retain their row references.
- Web logs include httpd directories, access_log, error_log, numeric rotations and gzip files. Partial reads are reported with the original file hash.
- Event exports that repeat a log without a time zone no longer double its sessions or lose their length, SIDs in `%{...}` or with a name behind them are read, and a time with a space before its offset is valid ISO text.
- Web logs with a date in the rotated name, `ssl_access_log` and logs packed twice are read, a `.gz` that holds plain text is read as text, and one that holds neither is reported.
- A repeated typed URL with the same time keeps it.
- Scheduled tasks also flag programs on a desktop in OneDrive or on another drive.
- The review mark of a web log stays when a resumed run finds more logs beside it.
- UserAssist exports of a mounted hive keep their row when no value can be decoded.

- Artifact lists and workbooks keep the original row when a failed rerun replaced its file listing.
- Recorded dates keep their original day and offset. Search, filters and timeline exports separate partial overlaps from confirmed matches.
- The grid, CSV, filters and timeline honor separately recorded UTC offsets. Excel includes the selected display time alongside the source fields.
- File-derived timestamps retain the recorded file zone in history rows and exports.
- Drive and folder searches recognize Windows namespace prefixes in existing indexes and keep the drive letter.
- Ordinary searches include iOS backup folders without treating the manifest hash or stored file identifier as a content hash.
- Source searches count equivalent case and Unicode spellings once, including across page boundaries.
- Workbook headers describe the actual source of file times, including older and mixed runs.
- Mail previews retain size, digest and export availability for attachments completed before a later body was cut.
- Indexed timeline references keep their own time labels and recorded date precision after merging.
- Fall back to source scanning for plain searches on incompatible indexes and keep index-only queries explicit.
- Avoid building the Unicode case expansion table on the first search for uncased document text.
- Keep counts of a dated search exact unless a record without a certain time could change them.
- The display time of the workbook follows the console list and marks a time of the copy.
- The server sorts a timeline clock by the offset recorded beside it, as the console does.

- Mobile contact IDs are matched to message authors and cited only within the identified service.
- HTML exports keep cells aligned across row spans and omitted closing tags.
- Spreadsheet dates combine with separate clocks without overwriting an explicit midnight.
- Mobile tables use populated fields and source context to keep deleted texts, attachment-only messages, recorded calls and contacts in their own categories.
- Calls use the stated remote number. Message names and numbers stay separate, and group membership alone no longer implies receipt.
- Mobile mail and messages keep separate send and receipt times and preserve unknown zones. Split call dates and clocks now combine.
- Desktop chat logs retain room-specific messages and cite matching pinned, starred and backup copies on the original row.
- Valid local deletion timestamps restore the deleted-message warning without assigning a time zone.
- Named inline text and HTML alternatives remain in the mail body and link preview while attached files and enclosed messages stay separate.
- Mobile report entries retain names, phone numbers, content, transaction details and the meaning of each recorded time.
- Reviews follow unchanged mobile source cells and individual mail files when parser corrections change their displayed records.
- Phone export rows without their text, subject or length keep their kind, and an empty column of another kind (event ID, web
  address, call length) no longer hides a row.
- A yes/no flag under `Sent` or `Received` is no time, and an exact time beside a local send time is kept.
- A spreadsheet day stored as midnight takes the clock from the column beside it.
- HTML exports with missing row tags, tables inside layout tables, headers of two rows and scripts in cells are read in place.
- Bank rows show the other party, its account and the note; calendar rows the people; calls the other number of `From` and `To`
  and the recording; media rows who sent them.
- Bookmark lists of a chat database that number their own entries add no second message.
- Mobile classification keeps English call clocks and service-qualified contacts while preserving header probes for known export schemas.

- Verify literal double-colon filenames against their own reviewed hashes.
- Link repeated archive document hits to the reviewed candidate in both directions.
- Reuse legacy document indexes without treating candidate positions as evidence changes.
- Keep the cited manifest and audit with the archived report across separate downloads.
- Restore recorded calendar days and retain their kind and zone in CASE exports and review links.
- Keep earlier ISO and UDF extraction trees separate when output names change.
- Track NTFS output renames independently of the capped collision report.
- Resume carving with equivalent legacy signature selections.
- Validate uncited legacy appendix sizes by file path and SHA-256, also when several marks name one file.
- Preserve encapsulated message bodies when carving consecutive mail.
- Keep complete final Zone.Identifier lines at the read limit.
- Keep evidence and acquisition-copy times distinct in filtered workbooks and collection caches.
- Merge report selection, verdict attribution, notes and tags by their own edit histories.
- Validate WAV headers beyond small extraction limits while keeping truncated copies bounded.
- Show an evidence row once in the case search and the CASE export after a run of an older version is resumed; rows whose values a new reader changed stay visible.
- Take a row out of the report when it is excluded in either review store, and keep the tags of both stores.
- Keep making case reports when the history folder also holds a loose file.
- Keep mail whose body holds only returned headers (`text/rfc822-headers`) in one piece when carving.

- Reports keep the time of an event even when the copy was modified at the same instant.
- Mail lists, reports and timelines distinguish sending, delivery and mailbox item creation.
- Reports keep copied and blind-copied recipients separate and show the count when attachment names are missing.
- Encrypted documents and possible text omissions no longer count as file access failures.
- Reports identify which unread paths were recorded before the list was cut off.
- ZIP member times are labelled as local modification times and only converted times carry KST.
- Chat titles include the user when the service and account still leave a tie.
- Chat messages and the last message time retain submillisecond order.
- Document search no longer claims a chat was never read as messages.
- Call reports show the phone number alongside the name and state the duration in seconds.
- A message excerpt is omitted when the report already shows the same body.
- The command line and reports distinguish cancelled text extraction from a read error.
- Folder access guidance no longer promises that a retry will succeed.

- Audit logs with a large field before the first identifying keys are checked up to 8 MiB and disclose an unresolved cut.
- Stored ZIP files retain audit records identified by their own schemas without treating ordinary files as export metadata.
- A Library folder alone no longer moves Linux system jobs and their writable-path warnings to macOS.
- Login lists and background items survive mixed system and home copies even when the account is unknown.
- Pending at jobs keep their actual file name, numeric UID and all candidate accounts when a UID is shared.
- W3C logs keep requests that begin with a query or cookie containing an equals sign.
- Shared macOS shell histories yield one command and warning per source line. Linux-only runs still read passwd homes.
- Yearless logs mark relative years as estimates and distinguish sparse year boundaries from reordered entries.
- Structured requests retain a readable timestamp when an earlier field or numeric ts cannot be interpreted.
- Abbreviated WebDAV requests retain their method, target and time without a protocol or status field.
- Audit rows with missing trailing cells retain accounts when the object URL confirms the column positions.
- Short rows with verified column positions help resolve ambiguous dates without using shifted account values.
- CSV header detection keeps complete rows read before an oversized cell or line and reports the limit.
- Resuming a case keeps the cached output of readers that only import shared helpers from the updated collectors.

- 증거 소스 has a button that processes another partition of the image as its own job.
- A run over many files needs less memory: with 100,000 files, one process and the native engines the peak was 0.76 GB instead of 1.07 GB.
- An image with a part that cannot be read gives the files of the rest, and the run ends as `일부 완료` with the number
  of places and files. It ends with the reason when nothing of the image can be read any more, or not the places that
  describe its disk and file system.
- `전체 처리` lists the files and documents of the whole evidence, not only those below `Users`. A case processed before needs a new run.
- A run whose evidence disappears while it is read (a drive that was pulled) fails with that reason. A run with documents that could not
  be opened, or with evidence that holds no file, is `일부 완료`. 분석 못 한 데이터 counts unread files, unopened folders and damaged parts.
- 이어서 실행 of a job that went on as a later job is refused; it wrote over the later results and verdicts.
- The case report names each time by the event it is of (다운로드 완료, 대상 접근, the n-th last run of Prefetch), says that a deleted file has
  no content when none was recovered, and no longer calls an item without a verdict reviewed or prints how often an indicator is in the outputs.
  It claims Korean time only for times whose zone is known, reads the date of a mail header, and has one number for one content.
- A result opened on another computer, the submission manifest and the exported lists carry the case and evidence numbers.
- `rapidtriage verify` calls a report or workbook on its own unverifiable instead of failed.
- An empty file or another file named `.E01` is refused as no image. The console says when it lost the connection to the program.
- The report page shows the processing state and the items without a verdict before the export.
- A run that fails for a missing or cut part of an image, an encrypted partition (BitLocker, LUKS) or a file system that Rapid
  does not read says which of them it is, in the console too. An image of a BitLocker volume is no longer called cut, and the
  report no longer calls an encrypted partition NTFS.
- The first page no longer calls the files of one partition those of the whole image.
- The summary on the first page says 일부 완료 for a run that left steps undone. The 처리 문제 of an open page are read again when a
  later run in the folder starts or stops. The separate viewer window keeps what it knows of its run when another one is imported.
