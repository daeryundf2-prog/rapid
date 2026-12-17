import unittest

from rapidtriage.artifacts.url_redaction import (
    REDACTED_VALUE,
    is_sensitive_query_key,
    redact_text_urls,
    redact_url,
    redact_url_fields,
    url_sha256,
)


class UrlRedactionTests(unittest.TestCase):
    def test_sensitive_values_replaced_keys_kept(self) -> None:
        url = "https://cdn.discordapp.com/attachments/1/2/a.png?ex=66a&is=66b&hm=abc123&size=1"
        self.assertEqual(
            redact_url(url),
            f"https://cdn.discordapp.com/attachments/1/2/a.png?ex={REDACTED_VALUE}&is={REDACTED_VALUE}&hm={REDACTED_VALUE}&size=1",
        )
        signed = "https://b.s3.amazonaws.com/o?X-Amz-Credential=AKIA%2F1&X-Amz-Signature=dead&X-Amz-Date=20240101"
        out = redact_url(signed)
        self.assertNotIn("dead", out)
        self.assertNotIn("AKIA", out)
        self.assertIn("X-Amz-Date=20240101", out)
        self.assertNotIn("eyJ0", redact_url("https://t.sharepoint.com/download.aspx?UniqueId=1&TEMPAUTH=eyJ0x"))
        self.assertNotIn("s3cr", redact_url("https://a/cb#access_token=s3cr&state=1"))
        slack = redact_url("https://files.slack.com/files-pri/T1-F1/a.pdf?t=xoxe-123-abc")
        self.assertEqual(slack, f"https://files.slack.com/files-pri/T1-F1/a.pdf?t={REDACTED_VALUE}")
        self.assertEqual(redact_url("https://youtube.com/watch?v=1&t=30s"), "https://youtube.com/watch?v=1&t=30s")

    def test_non_sensitive_and_non_strings_untouched(self) -> None:
        for value in ("https://a/?keyword=1&monkey=2", "https://a/?key=", "plain text", "", None, 5):
            self.assertEqual(redact_url(value), value)

    def test_cache_key_with_embedded_urls(self) -> None:
        key = "1/0/_dk_https://a.com https://a.com https://x/y?sig=zzz&v=1"
        self.assertEqual(redact_url(key), f"1/0/_dk_https://a.com https://a.com https://x/y?sig={REDACTED_VALUE}&v=1")

    def test_fields_keep_raw_sha256(self) -> None:
        raw = "https://a/?token=abc"
        row = redact_url_fields({"url": raw, "location": "https://a/b", "n": 1}, ("url", "location", "missing"))
        self.assertEqual(row["url"], f"https://a/?token={REDACTED_VALUE}")
        self.assertEqual(row["url_sha256"], url_sha256(raw))
        self.assertTrue(row["url_tokens_redacted"])
        self.assertNotIn("location_sha256", row)
        values, changed = redact_text_urls(["GET https://a/?sid=1 200", "no url"])
        self.assertTrue(changed)
        self.assertEqual(values[1], "no url")
        self.assertNotIn("sid=1", values[0])

    def test_compound_secret_key_names_masked_evidence_keys_kept(self) -> None:
        names = (
            "x-api-key",
            "subscription-key",
            "private_token",
            "accessToken",
            "sessionid",
            "sessionId",
            "jwt",
            "pwd",
            "passwd",
            "client_assertion",
            "X-Amz-Credential",
            "code",
        )
        query = "&".join(f"{name}=SECRET{index}VALUE" for index, name in enumerate(names))
        redacted = redact_url(f"https://api.example.com/v1/items?page=3&{query}")
        for index in range(len(names)):
            self.assertNotIn(f"SECRET{index}VALUE", redacted)
        self.assertIn("page=3", redacted)
        for name in ("keyword", "monkey", "author", "zipcode", "passage", "signup", "page", "q"):
            self.assertFalse(is_sensitive_query_key(name), name)
        kept = "https://api.example.com/v1/items?zipcode=12345&keyword=x&author=a&limit=5"
        self.assertEqual(redact_url(kept), kept)

    def test_placeholder_parameter_masks_userinfo_and_query(self) -> None:
        redacted = redact_url(
            "https://user:PASSSECRET@api.example.com/v1/items"
            "?page=2&api_key=KEYSECRET&Access_Token=TOKSECRET&sig=SIGSECRET&q=a%20b",
            placeholder="<REDACTED>",
        )
        self.assertEqual(
            redacted,
            "https://<REDACTED>@api.example.com/v1/items"
            "?page=2&api_key=<REDACTED>&Access_Token=<REDACTED>&sig=<REDACTED>&q=a%20b",
        )
        self.assertNotIn(REDACTED_VALUE, redacted)
        plain = "https://api.example.com/v1/items?page=2"
        self.assertEqual(redact_url(plain, placeholder="<REDACTED>"), plain)

    def test_userinfo_ends_at_last_at_sign_before_path(self) -> None:
        self.assertEqual(redact_url("https://user:p@ss@host/x", placeholder="<R>"), "https://<R>@host/x")
        self.assertEqual(redact_url("ftp://a@b:c@d@files.example.org/"), f"ftp://{REDACTED_VALUE}@files.example.org/")
        for kept in (
            "https://www.google.com/maps/@37.5,127.0,15z",
            "mail alice@example.com",
            "https://a.example.com/x?to=bob@example.com",
            "https://a.example.com/u/@handle",
        ):
            self.assertEqual(redact_url(kept), kept)

    def test_onedrive_authkey_and_php_session_masked(self) -> None:
        names = ("authkey", "accesskey", "AWSAccessKeyId", "privatekey", "PHPSESSID", "passcode")
        query = "&".join(f"{name}=SECRET{index}VALUE" for index, name in enumerate(names))
        redacted = redact_url(f"https://onedrive.live.com/redir?resid=1&{query}")
        for index in range(len(names)):
            self.assertNotIn(f"SECRET{index}VALUE", redacted)
        self.assertIn("resid=1", redacted)


if __name__ == "__main__":
    unittest.main()
