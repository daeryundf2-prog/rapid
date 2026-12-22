"""Value maps of a provider manifest applied to event messages.

Windows Event Log manifest schema, "bitMap" and "valueMap" (Microsoft Learn): a bit map names every bit that is set in
the value, a value map names one whole value.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.eventlog.message_catalog import (
    load_event_message_catalog,
)
from rapidtriage.artifacts.windows.eventlog.messages import render_event_message

PROVIDER = "Synthetic-Access-Provider"
MANIFEST = f"""<?xml version="1.0" encoding="UTF-8"?>
<instrumentationManifest xmlns="http://schemas.microsoft.com/win/2004/08/events">
  <instrumentation><events>
    <provider name="{PROVIDER}" guid="{{11111111-2222-3333-4444-555555555555}}">
      <maps>
        <bitMap name="Access">
          <map value="0x1" message="$(string.Read)"/>
          <map value="0x2" message="$(string.Write)"/>
          <map value="0x10" message="$(string.Delete)"/>
        </bitMap>
        <valueMap name="Result">
          <map value="1" message="$(string.Allowed)"/>
          <map value="2" message="$(string.Denied)"/>
        </valueMap>
      </maps>
      <templates><template tid="T1">
        <data name="Mask" inType="win:UInt32" map="Access"/>
        <data name="Outcome" inType="win:UInt32" map="Result"/>
        <data name="Path" inType="win:UnicodeString"/>
      </template></templates>
      <events><event value="900" message="$(string.Opened)" template="T1"/></events>
    </provider>
  </events></instrumentation>
  <localization><resources culture="en-US"><stringTable>
    <string id="Opened" value="%3 opened with [%1], result %2."/>
    <string id="Read" value="ReadData"/><string id="Write" value="WriteData"/><string id="Delete" value="Delete"/>
    <string id="Allowed" value="allowed"/><string id="Denied" value="denied"/>
  </stringTable></resources></localization>
</instrumentationManifest>
"""


class ManifestMapTests(unittest.TestCase):
    def render(self, mask: str, outcome: str) -> dict[str, object]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "provider.man"
            path.write_text(MANIFEST, encoding="utf-8")
            catalog = load_event_message_catalog(path)
        return render_event_message(
            provider_name=PROVIDER,
            event_id="900",
            category="",
            data={"Mask": mask, "Outcome": outcome, "Path": "C:\\a.txt"},
            raw_preview="",
            is_native_evtx=False,
            message_catalog=catalog,
        )

    def test_every_set_bit_is_named(self) -> None:
        for mask in ("0x13", "19"):
            with self.subTest(mask=mask):
                self.assertEqual(self.render(mask, "2")["message"], "C:\\a.txt opened with [ReadData, WriteData, Delete], result denied.")

    def test_one_bit_and_bits_without_a_name(self) -> None:
        self.assertIn("[WriteData]", str(self.render("0x2", "1")["message"]))
        # WHY: 0x4 has no map entry: the raw evidence value stays instead of a wrong or empty name.
        self.assertIn("[0x4]", str(self.render("0x4", "1")["message"]))
        partly = self.render("0x12", "1")
        self.assertIn("[WriteData, Delete]", str(partly["message"]))
        self.assertIn("0x12", [field.get("raw_value") for field in partly["used_fields"]])

    def test_value_map_matches_the_whole_value_only(self) -> None:
        """Value 3 is neither "allowed" nor "denied", although it shares their bits."""
        self.assertTrue(str(self.render("0x1", "3")["message"]).endswith("result 3."))


if __name__ == "__main__":
    unittest.main()
