import sqlite3
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.phone_link import (
    WindowsPhoneLinkProvider,
    _DeviceRun,
)


class PhoneEvidenceTests(unittest.TestCase):
    def read(self, sql):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "phone.db"
            conn = sqlite3.connect(path)
            conn.executescript(sql)
            conn.close()
            self.run_data = _DeviceRun("", path.parent)
            WindowsPhoneLinkProvider()._database(self.run_data, path)
            return [r.details for r in self.run_data.rows]

    def test_part_key(self):
        for key, expected in [(" REFERENCES mms(_id)", ["left", "right"]),
                              (" REFERENCES mms(message_id)", ["right", "left"]), ("", ["", ""])]:
            with self.subTest(key=key):
                rows = self.read("CREATE TABLE mms(_id INTEGER PRIMARY KEY,message_id UNIQUE,msg_box,address);"
                                 "INSERT INTO mms VALUES(1,2,1,'a'),(2,1,1,'b');"
                                 f"CREATE TABLE part(mid{key},text,ct);"
                                 "INSERT INTO part VALUES(1,'left','text/plain'),(2,'right','text/plain');")
                self.assertEqual([r["message_text"] for r in rows], expected)
                self.assertEqual([r["message_id"] for r in rows], ["2", "1"])
                if not key:
                    self.assertTrue(self.run_data.databases[0]["unlinked_parts"])

    def test_contact_keys(self):
        rows = self.read("CREATE TABLE contact(id,display_name,raw_contact_id);"
                         "INSERT INTO contact VALUES(1,'a',2),(2,'b',5);"
                         "CREATE TABLE phonenumber(raw_contact_id,number);"
                         "INSERT INTO phonenumber VALUES(2,'555'),(5,'666'),(3,'777');")
        self.assertEqual([r["phones"] for r in rows], [["555"], ["666"]])
        self.assertIn("777", str(self.run_data.databases[0]["unlinked_contact_values"]))

    def test_incoming(self):
        rows = self.read("CREATE TABLE conversation(id,display_name);INSERT INTO conversation VALUES(1,'group');"
                         "CREATE TABLE sms(id,type,body,to_address,address,thread_id);"
                         "INSERT INTO sms VALUES(1,1,'a','self',NULL,NULL),(2,1,'b','self','peer',NULL),(3,1,'c',NULL,NULL,1);")
        self.assertEqual([(r["sender"], r["counterpart"]) for r in rows], [("", ""), ("peer", "peer"), ("", "")])

    def test_calls(self):
        self.assertFalse(self.read("CREATE TABLE call_blocklist(number);INSERT INTO call_blocklist VALUES('555');"))

    def test_shared_column_and_repeated_parent(self):
        rows = self.read("CREATE TABLE mms(id INTEGER PRIMARY KEY,message_id,msg_box);INSERT INTO mms VALUES(1,2,1),(2,1,1);"
                         "CREATE TABLE mms_part(message_id,text);INSERT INTO mms_part VALUES(2,'left'),(1,'right');"
                         "CREATE TABLE contact(id INTEGER PRIMARY KEY,contact_id,display_name);INSERT INTO contact VALUES(1,2,'a'),(2,2,'b'),(3,1,'c');"
                         "CREATE TABLE phonenumber(contact_id,number);INSERT INTO phonenumber VALUES(2,'555'),(1,'666');")
        self.assertEqual([r["message_text"] for r in rows if "message_text" in r], ["left", "right"])
        self.assertEqual([r["phones"] for r in rows if "phones" in r], [["555"], ["555"], ["666"]])
        self.assertNotIn("unlinked_contact_values", self.run_data.databases[0])

    def test_slide_text(self):
        for name in ("text_0.txt", "text000001.txt", "memo.txt"):
            with self.subTest(name=name):
                row = self.read("CREATE TABLE mms(_id,msg_box);INSERT INTO mms VALUES(1,1);CREATE TABLE part(mid,ct,text,name);"
                                "INSERT INTO part VALUES(1,'application/smil','<text src=\"memo.txt\"/>','smil.xml'),"
                                f"(1,'text/plain','typed','{name}'),(1,'text/plain','more',NULL),(1,'text/plain','inside','log.txt');")[0]
                self.assertEqual((row["message_text"], row["attachments"]), ("typed more", ["log.txt"]))
                self.assertEqual(row["attachment_texts"], [{"name": "log.txt", "text": "inside"}])

    def test_group_recipients(self):
        row = self.read("CREATE TABLE conversation(_id,recipients);INSERT INTO conversation VALUES(1,'555;666');"
                        "CREATE TABLE sms(_id,thread_id,type,body,address);INSERT INTO sms VALUES(1,1,2,'b','555');")[0]
        self.assertEqual(row["recipient"], "555;666")

    def test_call_tables(self):
        rows = self.read("CREATE TABLE phone_calls(number,direction,received_time);INSERT INTO phone_calls VALUES('5',1,1700000000000);"
                         "CREATE TABLE call_blocklist(number,type,date);INSERT INTO call_blocklist VALUES('6',1,1700000000000);")
        self.assertEqual([r["phone_number"] for r in rows], ["5"])

    def test_order(self):
        row = self.read("CREATE TABLE mms(id,msg_box);INSERT INTO mms VALUES(1,1);CREATE TABLE part(mid,seq,text,ct);"
                        "INSERT INTO part VALUES(1,2,'second','text/plain'),(1,1,'first','text/plain');")[0]
        self.assertEqual(row["message_text"], "first second")

    def test_length(self):
        row = self.read(f"CREATE TABLE sms(id,body);INSERT INTO sms VALUES(1,'{'a' * 8000}end');")[0]
        self.assertTrue(row["message_text_truncated"])
        self.assertEqual(row["message_text_length"], 8003)
        self.assertTrue(self.run_data.capped)

    def test_capacity(self):
        rows = self.read("".join(f"CREATE TABLE a{i}(x);" for i in range(200)) + "CREATE TABLE sms(id,body);INSERT INTO sms VALUES(1,'ok');")
        self.assertEqual(len(rows), 1)
        self.assertEqual(self.run_data.databases[0]["table_count"], 201)
        self.assertTrue(self.run_data.capped)

    def test_files(self):
        row = self.read("CREATE TABLE mms(_id,msg_box);INSERT INTO mms VALUES(1,1);CREATE TABLE part(mid,text,ct,name);"
                        "INSERT INTO part VALUES(1,'hi','text/plain',NULL),(1,'report','text/plain','report.txt'),"
                        "(1,'BEGIN:VCARD','text/x-vcard','contact.vcf');")[0]
        self.assertEqual((row["message_text"], row["attachments"]), ("hi", ["report.txt", "contact.vcf"]))
