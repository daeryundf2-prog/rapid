#!/usr/bin/env python3
"""Check a Rapid run of the NIST CFReDS Data Leakage PC image against the published answers.

The expected values are the ones printed in leakage-answers.pdf (NIST, 2018-07-23), section 6.
Times stay as printed, with their offset: answers 6 and 10 use UTC-5, the others UTC-4.

Each item compares every published value that a row of the run can hold:
`found`    a row holds all of them
`wrong`    there are rows for the same object, but none agrees in every value, or one of them
           contradicts an answer that describes a single object
`missing`  there is no row for the object
An event has no name but its ID and time. While the log holds other rows with that ID that no answer
names, an absent event is therefore graded `wrong` and not `missing`.

Where the published text has a slip or the evidence holds another value, the published value stays
the expected one and the item fails. DISPUTED names the reason, and an item is marked with it only
when the run holds the value of the evidence. NOT_COMPARED counts the published values without a row.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import unicodedata
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator
from datetime import datetime, timedelta, timezone
from functools import cached_property
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import unquote_plus

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from rapidtriage.core.artifact_profiles import iter_payload_records

Row = dict[str, Any]


def at(stamp: str, hours: int = 4) -> datetime:
    """A published time; a short one like 23T14:02:09 is a day of March 2015."""
    full = stamp if stamp.startswith("20") else f"2015-03-{stamp}"
    return datetime.fromisoformat(full).replace(tzinfo=timezone(timedelta(hours=-hours)))


class Like(NamedTuple):
    """A published value that needs more than equality to compare."""

    published: str
    test: Callable[[Any], bool]


SHARE = r"\\10.11.11.128\secured_drive"
STICK = r"E:\Secret Project Data"
HOME = "C:\\Users\\informant\\"
DESKTOP = HOME + "Desktop\\"
BURN = HOME + r"AppData\Local\Microsoft\Windows\Burn\Burn" + "\\"
PEOPLE = {"spy": "spy.conspirator@nist.gov", "iaman": "iaman.informant@nist.gov"}
IMAGE_HASHES = {"md5": "A49D1254C873808C58E6F1BCD60B5BDE", "sha1": "AFE5C9AB487BD47A8A9856B1371C2384D44FD785"}
# WHY: answer 6 prints '-' for a time that the evidence should not hold; it is an empty string here.
ACCOUNTS = (
    ("informant", 1000, 10, "22T09:33:54", "25T09:45:59", "25T09:45:43"),
    ("admin11", 1001, 2, "22T10:51:54", "22T10:57:02", "22T10:53:02"),
    ("ITechTeam", 1002, 0, "22T10:52:30", "", ""),
    ("Temporary", 1003, 1, "22T10:53:01", "22T10:55:57", "22T10:56:37"),
)
PROGRAMS = (
    ("22T10:04:14", "Microsoft Office Professional Plus 2013", "15.0.4420.1017", "Microsoft Corporation", r"C:\Program Files\Microsoft Office"),
    ("22T10:11:51", "Google Chrome", "41.0.2272.101", "Google Inc.", r"C:\Program Files (x86)\Google\Chrome\Application"),
    ("22T10:16:03", "Google Update Helper", "1.3.26.9", "Google Inc.", ""),
    ("23T15:00:45", "Apple Application Support", "3.0.6", "Apple Inc.", r"C:\Program Files (x86)\Common Files\Apple\Apple Application Support"),
    ("23T15:00:58", "Bonjour", "3.0.0.10", "Apple Inc.", r"C:\Program Files (x86)\Bonjour"),
    ("23T15:01:01", "Apple Software Update", "2.1.3.127", "Apple Inc.", r"C:\Program Files (x86)\Apple Software Update"),
    ("23T15:02:46", "Google Drive", "1.20.8672.3137", "Google Inc.", ""),
    ("25T09:51:39", "Microsoft .NET Framework 4", "4.0.30319", "Microsoft Corporation", r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319"),
    ("25T09:57:31", "Eraser", "6.2.2962", "The Eraser Project", ""),
)
USB = (
    ("4C530012450531101593", "23T14:31:10", "24T09:38:00"), ("4C530012550531106501", "24T09:58:32", "24T09:58:33"),
)
PREFETCH = r"""
24T14:29:07 1 C:\PROGRAM FILES\MICROSOFT GAMES\SOLITAIRE\SOLITAIRE.EXE
24T14:31:55 2 C:\Windows\System32\StikyNot.exe
24T17:05:38 71 C:\PROGRAM FILES (X86)\GOOGLE\CHROME\APPLICATION\CHROME.EXE
25T10:41:03 1 C:\PROGRAM FILES\MICROSOFT OFFICE\OFFICE15\OUTLOOK.EXE
25T10:42:47 1 C:\PROGRAM FILES (X86)\WINDOWS MEDIA PLAYER\wmplayer.exe
25T10:50:14 1 C:\USERS\INFORMANT\DESKTOP\DOWNLOAD\ERASER 6.2.0.2962.EXE
25T10:50:15 1 C:\USERS\INFORMANT\APPDATA\LOCAL\TEMP\ERASERINSTALLBOOTSTRAPPER\DOTNETFX40_FULL_SETUP.EXE
25T10:57:56 1 C:\USERS\INFORMANT\DESKTOP\DOWNLOAD\CCSETUP504.EXE
25T11:13:30 2 C:\PROGRAM FILES\Eraser\Eraser.exe
25T11:15:50 2 C:\PROGRAM FILES\CCLEANER\CCLEANER64.EXE
25T11:16:00 38 C:\PROGRAM FILES (X86)\GOOGLE\UPDATE\GOOGLEUPDATE.EXE
25T11:18:29 1 C:\PROGRAM FILES\CCLEANER\UNINST.EXE
25T11:21:31 2 C:\PROGRAM FILES (X86)\GOOGLE\DRIVE\GOOGLEDRIVESYNC.EXE
25T11:22:06 2 C:\PROGRAM FILES\INTERNET EXPLORER\iexplore.exe
25T11:22:07 14 C:\PROGRAM FILES (X86)\INTERNET EXPLORER\iexplore.exe
25T11:24:48 3 C:\PROGRAM FILES\MICROSOFT OFFICE\OFFICE15\WINWORD.EXE
25T11:28:47 1 C:\Windows\System32\xpsrchvw.exe
"""
USERASSIST = r"""
22T11:12:32 1 C:\Users\informant\Desktop\Download\IE11-Windows6.1-x64-en-us.exe
23T16:26:50 1 C:\PROGRAM FILES\Microsoft Office\Office15\EXCEL.EXE
23T16:27:33 2 C:\PROGRAM FILES\Microsoft Office\Office15\POWERPNT.EXE
24T14:31:55 13 Microsoft.Windows.StickyNotes
25T10:41:03 5 C:\PROGRAM FILES\MICROSOFT OFFICE\OFFICE15\OUTLOOK.EXE
25T10:42:47 1 Microsoft.Windows.MediaPlayer32
25T10:50:14 1 C:\USERS\INFORMANT\DESKTOP\DOWNLOAD\ERASER 6.2.0.2962.EXE
25T10:57:56 1 C:\USERS\INFORMANT\DESKTOP\DOWNLOAD\CCSETUP504.EXE
25T11:12:28 1 C:\PROGRAM FILES\Eraser\Eraser.exe
25T11:15:50 1 C:\PROGRAM FILES\CCLEANER\CCLEANER64.EXE
25T11:21:30 1 C:\PROGRAM FILES (X86)\GOOGLE\DRIVE\GOOGLEDRIVESYNC.EXE
25T11:24:48 4 C:\PROGRAM FILES\MICROSOFT OFFICE\OFFICE15\WINWORD.EXE
25T11:28:47 1 C:\Windows\System32\xpsrchvw.exe
N/A N/A C:\Users\informant\Downloads\icloudsetup.exe
N/A N/A C:\PROGRAM FILES (X86)\Common Files\Apple\Internet Services\iCloud.exe
N/A N/A C:\Users\informant\AppData\Local\Temp\eraserInstallBootstrapper\dotNetFx40_Full_setup.exe
"""
SHIMCACHE = r"""
22T11:11:04 C:\Users\informant\Desktop\temp\IE11-Windows6.1-x64-en-us.exe
22T11:11:04 C:\Users\informant\Desktop\Download\IE11-Windows6.1-x64-en-us.exe
23T15:56:33 C:\Users\informant\Downloads\googledrivesync.exe
23T15:56:33 C:\Users\INFORM~1\AppData\Local\Temp\GUMA150.tmp\GoogleUpdateSetup.exe
23T15:56:33 C:\Users\informant\Downloads\icloudsetup.exe
23T16:00:59 C:\Windows\Installer\{789A5B64-9DD9-4BA5-915A-F0FC0A1B7BFE}\AppleSoftwareUpdateIco.exe
23T16:02:07 C:\Users\INFORM~1\AppData\Local\Temp\GUMA150.tmp\GoogleUpdate.exe
23T16:02:09 C:\Program Files (x86)\GUMA94B.tmp\GoogleUpdate.exe
25T10:47:40 C:\Users\informant\Desktop\Download\Eraser 6.2.0.2962.exe
25T10:48:28 C:\Users\informant\Desktop\Download\ccsetup504.exe
25T10:50:15 C:\Users\INFORM~1\AppData\Local\Temp\eraserInstallBootstrapper\dotNetFx40_Full_setup.exe
"""
MUICACHE = (
    r"C:\Program Files\Internet Explorer\iexplorer.exe",
    r"C:\Users\informant\Desktop\Download\IE11-Windows6.1-x64-en-us.exe", r"C:\Windows\System32\xpsrchvw.exe",
)
EVENTS = {
    4608: "22T10:51:14 23T13:24:23 24T09:21:29 25T09:05:41",
    4624: "22T11:00:08 22T11:22:54 23T13:24:23 23T14:36:07 23T16:00:22 23T16:01:02 24T09:21:29 24T09:23:40 24T11:14:30 24T11:22:39 24T11:46:14 24T14:28:38 24T16:58:52 25T09:05:41 25T09:07:49 25T09:23:59 25T10:31:53 25T10:50:28 25T10:50:30 25T10:50:50 25T10:56:55 25T10:57:18 25T11:18:54",
    4647: "22T12:00:08 23T17:02:53 24T17:07:25 25T11:30:57",
    1100: "22T12:00:09 23T17:02:59 24T17:07:26 25T11:31:00",
    4637: "25T10:45:59",
}
BROWSER_PATHS = (
    r"AppData\Local\Microsoft\Windows\History", r"AppData\Local\Microsoft\Windows\Temporary Internet Files",
    r"AppData\Roaming\Microsoft\Windows\Cookies", r"AppData\Local\Microsoft\Windows\WebCache\WebCacheV01.dat",
    *(rf"AppData\Local\Google\Chrome\User Data\Default\{name}" for name in (
        "History", "Application Cache", "Media Cache", "GPUCache", "Cookies", "Extension Cookies", "Extensions")),
)
# WHY: the PDF cuts two URLs after a hyphen; VISITS keeps them as printed and compares them as a prefix.
VISITS = r"""
22T11:09:01 IE8 http://windows.microsoft.com/en-us/internet-explorer/ie-8-welcome
22T11:09:47 IE8 https://www.google.com/
22T11:10:50 IE8 http://windows.microsoft.com/en-us/internet-explorer/download-ie
22T11:11:04 IE8 http://download.microsoft.com/download/7/1/7/7179A150-F2D2-4502-9D70-4B59EA148EAA/IE11-Windows6.1-x64-en-us.exe
22T11:11:06 IE8 https://dl.google.com/update2/1.3.26.9/GoogleInstaller_en.application?appguid%3D%7B8A69D345-D564-463C-AFF1-
22T11:11:58 Chrome https://www.google.com/intl/en/chrome/browser/welcome.html
22T11:27:59 Chrome https://www.google.com/#q=outlook+2013+settings
23T13:26:58 Chrome http://www.bing.com/
23T13:26:58 Chrome https://www.google.com/webhp?hl=en
23T13:27:36 IE11 http://go.microsoft.com/fwlink/?LinkId=69157
23T13:27:49 IE11 http://www.microsoft.com/en-us/ie-firstrun/win-7/ie-11/vie
23T14:02:09 Chrome https://www.google.com/webhp?hl=en#hl=en&q=data+leakage+methods
23T14:02:18 Chrome http://www.sans.org/reading-room/whitepapers/awareness/data-leakage-threats-mitigation_1931
23T14:02:44 Chrome https://www.google.com/webhp?hl=en#hl=en&q=leaking+confidential+information
23T14:03:40 Chrome https://www.google.com/webhp?hl=en#hl=en&q=information+leakage+cases
23T14:04:54 Chrome http://www.emirates247.com/business/technology/top-5-sources-leaking-personal-data-2015-03-
23T14:05:48 Chrome https://www.google.com/search?q=information+leakage+cases&hl=en&biw=950&bih=499&site=webhp&tbm=vid&source=lnms&sa=X&ei=3VUQVYH3FMO1sQTf1YGwBw&ved=0CAoQ_AUoBA&dpr=1#hl=en&q=intellectual+property+theft
23T14:05:55 Chrome http://www.fbi.gov/about-us/investigate/white_collar/ipr/ipr
23T14:06:01 Chrome http://en.wikipedia.org/wiki/Intellectual_property
23T14:06:27 Chrome https://www.google.com/search?q=information+leakage+cases&hl=en&biw=950&bih=499&site=webhp&tbm=vid&source=lnms&sa=X&ei=3VUQVYH3FMO1sQTf1YGwBw&ved=0CAoQ_AUoBA&dpr=1#hl=en&q=how+to+leak+a+secret
23T14:06:53 Chrome http://research.microsoft.com/en-us/um/people/yael/publications/2001-leak_secret.pdf
23T14:07:58 IE11 http://www.bing.com/news/search?q=file+sharing+and+tethering&FORM=HDRSC6
23T14:08:18 IE11 http://sysinfotools.com/blog/tethering-internet-files-sharing/
23T14:08:31 IE11 http://www.bing.com/search?q=DLP%20DRM&qs=n&form=QBRE&pq=dlp%20drm&sc=8-7&sp=-1&sk=&cvid=6e206ee8751e4ad89f882ed52daf3aea&sid=BE5E388F8757406CAA32E58334719A20&format=jsonv2&jsoncbid=0
23T14:08:54 IE11 http://www.bing.com/search?q=e-mail%20investigation&qs=n&form=QBRE&pq=e-mail%20investigation&sc=8-7&sp=-1&sk=&cvid=fe1c3738d8c7471284731724166959af&sid=BE5E388F8757406CAA32E58334719A20&format=jsonv2&jsoncbid=1
23T14:10:03 IE11 http://www.bing.com/search?q=Forensic+Email+Investigation&FORM=QSRE1&sid=BE5E388F8757406CAA32E58334719A20&format=jsonv2&jsoncbid=3
23T14:10:27 IE11 http://www.bing.com/search?q=what%20is%20windows%20system%20artifacts&qs=n&form=QBRE&pq=what%20is%20windows%20system%20artifacts&sc=0-27&sp=-1&sk=&cvid=1ef4ace146854d97acf263b53bf97b8c&sid=BE5E388F8757406CAA32E58334719A20&format=jsonv2&jsoncbid=4
23T14:11:12 IE11 http://resources.infosecinstitute.com/windows-systems-and-artifacts-in-digital-forensics-part-i-registry/
23T14:11:50 IE11 http://www.bing.com/search?q=investigation%20on%20windows%20machine&qs=n&form=QBRE&pq=investigation%20on%20windows%20machine&sc=8-4&sp=-1&sk=&cvid=eb73de7f523c48769d56201379f55e67&sid=BE5E388F8757406CAA32E58334719A20&format=jsonv2&jsoncbid=5
23T14:12:07 IE11 https://technet.microsoft.com/en-us/library/cc162846.aspx
23T14:12:35 IE11 http://www.bing.com/search?q=windows%20event%20logs&qs=n&form=QBRE&pq=windows%20event%20logs&sc=0-32&sp=-1&sk=&cvid=36b33ac5151246398f7dc1ca79de069c&sid=BE5E388F8757406CAA32E58334719A20&format=jsonv2&jsoncbid=6
23T14:12:45 IE11 https://support.microsoft.com/en-us/kb/308427
23T14:12:52 IE11 http://en.wikipedia.org/wiki/Event_Viewer
23T14:13:20 IE11 http://www.bing.com/search?q=cd%20burning%20method&qs=n&form=QBRE&pq=cd%20burning%20method&sc=8-2&sp=-1&sk=&cvid=b7dbe6fb67424c578172ba57330a0894&sid=BE5E388F8757406CAA32E58334719A20&format=jsonv2&jsoncbid=7
23T14:13:37 IE11 http://www.bing.com/search?q=cd%20burning%20method%20in%20windows&qs=n&form=QBRE&pq=cd%20burning%20method%20in%20windows&sc=0-0&sp=-1&sk=&cvid=acec9b1dcb8146c58258ad65c770d76e&sid=BE5E388F8757406CAA32E58334719A20&format=jsonv2&jsoncbid=8
23T14:13:57 IE11 https://msdn.microsoft.com/en-us/library/windows/desktop/dd562212(v=vs.85).aspx
23T14:14:11 IE11 http://www.bing.com/search?q=external%20device%20and%20forensics&qs=n&form=QBRE&pq=external%20device%20and%20forensics&sc=8-9&sp=-1&sk=&cvid=c30c4b1f36114b1c9bc683838c69823a&sid=BE5E388F8757406CAA32E58334719A20&format=jsonv2&jsoncbid=9
23T14:14:24 IE11 http://www.forensicswiki.org/wiki/USB_History_Viewing
23T14:14:50 Chrome https://www.google.com/search?q=information+leakage+cases&hl=en&biw=950&bih=499&site=webhp&tbm=vid&source=lnms&sa=X&ei=3VUQVYH3FMO1sQTf1YGwBw&ved=0CAoQ_AUoBA&dpr=1#hl=en&q=cloud+storage
23T14:15:09 Chrome http://en.wikipedia.org/wiki/Cloud_storage
23T14:15:32 Chrome http://www.pcadvisor.co.uk/test-centre/internet/3506734/best-cloud-storage-dropbox-google-drive-onedrive-icloud/
23T14:15:44 Chrome https://www.google.com/search?q=information+leakage+cases&hl=en&biw=950&bih=499&site=webhp&tbm=vid&source=lnms&sa=X&ei=3VUQVYH3FMO1sQTf1YGwBw&ved=0CAoQ_AUoBA&dpr=1#hl=en&q=digital+forensics
23T14:15:49 Chrome http://en.wikipedia.org/wiki/Digital_forensics
23T14:16:06 Chrome http://nij.gov/topics/forensics/evidence/digital/pages/welcome.aspx
23T14:16:55 Chrome https://www.google.com/search?q=information+leakage+cases&hl=en&biw=950&bih=499&site=webhp&tbm=vid&source=lnms&sa=X&ei=3VUQVYH3FMO1sQTf1YGwBw&ved=0CAoQ_AUoBA&dpr=1#hl=en&q=how+to+delete+data
23T14:17:14 Chrome https://www.google.com/search?q=information+leakage+cases&hl=en&biw=950&bih=499&site=webhp&tbm=vid&source=lnms&sa=X&ei=3VUQVYH3FMO1sQTf1YGwBw&ved=0CAoQ_AUoBA&dpr=1#hl=en&q=anti-forensics
23T14:17:19 Chrome http://forensicswiki.org/wiki/Anti-forensic_techniques
23T14:18:00 Chrome https://defcon.org/images/defcon-20/dc-20-presentations/Perklin/DEFCON-20-Perklin-AntiForensics.pdf
23T14:18:10 Chrome https://www.google.com/search?q=information+leakage+cases&hl=en&biw=950&bih=499&site=webhp&tbm=vid&source=lnms&sa=X&ei=3VUQVYH3FMO1sQTf1YGwBw&ved=0CAoQ_AUoBA&dpr=1#hl=en&q=system+cleaner
23T14:18:30 Chrome https://www.google.com/search?q=information+leakage+cases&hl=en&biw=950&bih=499&site=webhp&tbm=vid&source=lnms&sa=X&ei=3VUQVYH3FMO1sQTf1YGwBw&ved=0CAoQ_AUoBA&dpr=1#hl=en&q=how+to+recover+data
23T14:19:03 Chrome https://www.google.com/search?q=information+leakage+cases&hl=en&biw=950&bih=499&site=webhp&tbm=vid&source=lnms&sa=X&ei=3VUQVYH3FMO1sQTf1YGwBw&ved=0CAoQ_AUoBA&dpr=1#hl=en&q=data+recovery+tools
23T14:19:17 Chrome http://en.wikipedia.org/wiki/List_of_data_recovery_software
23T14:19:21 Chrome http://www.forensicswiki.org/wiki/Tools:Data_Recovery
23T15:55:09 Chrome https://www.google.com/webhp?hl=en#hl=en&q=apple+icloud
23T15:55:28 Chrome https://www.apple.com/icloud/setup/pc.html
23T15:56:04 Chrome https://www.google.com/webhp?hl=en#hl=en&q=google+drive
23T15:56:15 Chrome https://www.google.com/drive/download/
23T16:43:52 IE11 http://www.bing.com/news?FORM=Z9LH3
23T16:45:30 IE11 http://www.bing.com/news?q=Soccer+News&FORM=NSBABR
23T16:53:46 IE11 http://www.bing.com/news?q=top+stories&FORM=NWRFSH
23T16:55:10 IE11 http://www.bing.com/news?q=world+news&FORM=NSBABR
23T16:55:18 IE11 http://www.bing.com/news?q=entertainment+news&FORM=NSBABR
23T16:55:54 IE11 http://www.bing.com/news?q=business+news&FORM=NSBABR
24T11:22:46 Chrome https://news.google.com/news/section?pz=1&cf=all&ned=us&topic=w&siidp=0b2226a6a5dab3b27ee85fc5e8d21f28f01e
24T11:23:16 Chrome https://news.google.com/news/section?pz=1&cf=all&ned=us&topic=tc&siidp=e6116f8175cb189b8dd7fd58ef6bc922ec04&ar=1427212899
24T14:59:52 Chrome https://news.google.com/news?pz=1&cf=all&ned=us&siidp=0c33ef04190b3734a22c5bae18801ff1041e
24T15:00:27 Chrome https://news.google.com/news/section?pz=1&cf=all&ned=us&topic=w&siidp=538c61c825aba06be7485be747a619778015
24T17:06:50 Chrome https://www.google.com/#q=security+checkpoint+cd-r
25T10:46:44 IE11 http://www.bing.com/search?q=anti-forensic+tools&qs=n&form=QBLH&pq=anti-forensic+tools&sc=8-13&sp=-1&sk=&cvid=e799e715fa2244a5a7967675bdcca9d3
25T10:46:54 IE11 http://www.bing.com/search?q=eraser&qs=n&form=QBRE&pq=eraser&sc=8-6&sp=-1&sk=&cvid=e3b983fe889944179093ff5199b2eac4&sid=C7E8F3776E804120B57C623F21EF33C4&format=jsonv2&jsoncbid=0
25T10:46:59 IE11 http://eraser.heidi.ie/
25T10:47:34 IE11 http://iweb.dl.sourceforge.net/project/eraser/Eraser%206/6.2/Eraser%206.2.0.2962.exe
25T10:47:51 IE11 http://www.bing.com/search?q=ccleaner&qs=n&form=QBRE&pq=ccleaner&sc=8-8&sp=-1&sk=&cvid=d434736d4e514ad497f68734a6779104&sid=C7E8F3776E804120B57C623F21EF33C4&format=jsonv2&jsoncbid=1
25T10:48:12 IE11 http://www.piriform.com/ccleaner/download
"""
SEARCHES = r"""
23T14:02:09 Chrome data leakage method
23T14:02:44 Chrome leaking confidential information
23T14:03:40 Chrome information leakage cases
23T14:05:48 Chrome intellectual property theft
23T14:06:27 Chrome how to leak a secret
23T14:07:58 IE11 file sharing and tethering
23T14:08:31 IE11 DLP DRM
23T14:08:54 IE11 e-mail investigation
23T14:10:03 IE11 Forensic Email Investigation
23T14:10:27 IE11 what is windows system artifacts
23T14:11:50 IE11 investigation on windows machine
23T14:12:35 IE11 windows event logs
23T14:13:20 IE11 cd burning method
23T14:13:37 IE11 cd burning method in windows
23T14:14:11 IE11 external device and forensics
23T14:14:50 Chrome cloud storage
23T14:15:44 Chrome digital forensics
23T14:16:55 Chrome how to delete data
23T14:17:14 Chrome anti-forensics
23T14:18:10 Chrome system cleaner
23T14:18:30 Chrome how to recover data
23T14:19:03 Chrome data recovery tools
23T15:55:09 Chrome apple icloud
23T15:56:04 Chrome google drive
24T17:06:50 Chrome security checkpoint cd-r
25T10:46:44 IE11 anti-forensic tools
25T10:46:54 IE11 eraser
25T10:47:51 IE11 ccleaner
"""
INDEXED_PAGES = r"""
22T11:09:22 http://windows.microsoft.com/en-us/internet-explorer/ie-8-welcome
22T11:09:23 http://www.msn.com/?ocid=iehp
22T11:09:40 https://www.google.com/?gws_rd=ssl
22T11:09:50 https://www.google.com/search?hl=en&source=hp&q=internet+explorer+11&gbv=2&oq=internet+explorer+11&gs_l=heirloom-hp.3..0l10.5163.7893.0.9562.20.13.0.7.7.0.156.1110.11j2.13.0.msedr...0...1ac.1.34.heirloom-hp..0.20.1250.5j7Xm44tv5w
22T11:09:52 http://www.google.com/url?url=http://windows.microsoft.com/en-us/internet-explorer/download-ie&rct=j&frm=1&q=&esrc=s&sa=U&ei=6ykQVZWLGbeJsQT7goDACg&ved=0CB8QFjAA&usg=AFQjCNEwsIz17kY-jTXbaWPcQDfBbVEi7A
22T11:09:54 http://windows.microsoft.com/en-us/internet-explorer/download-ie
22T11:09:56 http://www.google.com/url?url=http://windows.microsoft.com/en-us/internet-explorer/ie-11-worldwide-languages&rct=j&frm=1&q=&esrc=s&sa=U&ei=6ykQVZWLGbeJsQT7goDACg&ved=0CCoQFjAB&usg=AFQjCNE7UKIWEBiWO2N96IFeo6ZywhRLfw
22T11:10:24 http://windows.microsoft.com/en-us/internet-explorer/ie-11-worldwide-languages
22T11:10:54 https://www.google.com/webhp?hl=en
22T11:10:58 https://www.google.com/chrome/index.html?hl=en&brand=CHNG&utm_source=en-hpp&utm_medium=hpp&utm_campaign=en
22T11:11:06 http://download.microsoft.com/download/7/1/7/7179A150-F2D2-4502-9D70-4B59EA148EAA/IE11-Windows6.1-x64-en-us.exe
22T11:11:16 https://www.google.com/chrome/browser/thankyou.html?brand=CHNG&platform=win&clickonceinstalled=1
23T13:26:33 https://odc.officeapps.live.com/odc/emailhrd?lcid=1033&syslcid=1033&uilcid=1033&app=5&ver=15&build=15.0.4420&p=0&a=1&hm=1&sp=0
23T13:27:49 http://www.microsoft.com/en-us/ie-firstrun/win-7/ie-11/vie
23T13:27:49 http://www.bing.com/search
23T13:27:49 http://go.microsoft.com/fwlink/?LinkId=69157
23T13:28:19 http://www.bing.com/
23T14:07:52 http://www.bing.com/news/search?q=Top Stories&FORM=NSBABR
23T14:07:55 http://www.bing.com/search?q=Top+Stories&FORM=HDRSC1
23T14:07:58 http://www.bing.com/news/search?q=file+sharing+and+tethering&FORM=HDRSC6
23T14:08:00 http://www.bing.com/search?q=file+sharing+and+tethering&qs=n&form=QBLH&pq=file+sharing+and+tethering&sc=0-18&sp=-1&sk=&cvid=171b77e4ffd54b2a92c4e97abf995fe1
23T14:08:18 http://sysinfotools.com/blog/tethering-internet-files-sharing/
23T14:11:13 http://resources.infosecinstitute.com/windows-systems-and-artifacts-in-digital-forensics-part-i-registry/
23T14:12:08 https://technet.microsoft.com/en-us/library/cc162846.aspx
23T14:12:45 https://support.microsoft.com/en-us/kb/308427
23T14:12:52 http://en.wikipedia.org/wiki/Event_Viewer
23T14:13:58 https://msdn.microsoft.com/en-us/library/windows/desktop/dd562212(v=vs.85).aspx
23T14:14:25 http://www.forensicswiki.org/wiki/USB_History_Viewing
23T16:43:48 http://www.bing.com/search?q=external%20device%20and%20forensics&qs=n&form=QBRE&pq=external%20device%20and%20forensics&sc=8-9&sp=-1&sk=&cvid=c30c4b1f36114b1c9bc683838c69823a
23T16:43:50 http://www.bing.com/?FORM=Z9FD1
23T16:43:52 http://www.bing.com/news?FORM=Z9LH3
23T16:44:58 http://www.bing.com/news?q=science+technology+news&FORM=NWBTCB
23T16:45:22 http://www.wired.com/?p=1756538
23T16:45:30 http://www.bing.com/news?q=Soccer+News&FORM=NSBABR
23T16:53:47 http://www.bing.com/news?q=top+stories&FORM=NWRFSH
23T16:55:09 http://www.bing.com/news?q=us+news&FORM=NSBABR
23T16:55:10 http://www.bing.com/news?q=world+news&FORM=NSBABR
23T16:55:17 http://www.bing.com/news?q=local&FORM=NSBABR
23T16:55:18 http://www.bing.com/news?q=entertainment+news&FORM=NSBABR
23T16:55:29 http://www.bing.com/news?q=science+technology+news&FORM=NSBABR
23T16:55:55 http://www.bing.com/news?q=business+news&FORM=NSBABR
23T16:55:56 http://www.bing.com/news?q=political+news&FORM=NSBABR
23T16:55:57 http://www.bing.com/news?q=sports+news&FORM=NSBABR
23T16:55:59 http://www.bing.com/news?q=health+news&FORM=NSBABR
23T16:56:09 http://www.bing.com/news?q=top+stories&FORM=NSBABR
23T16:56:33 http://www.wired.com/2015/03/stealing-data-computers-using-heat/
"""
INDEXED_FILES = r"""
23T16:05:33 Google Drive.lnk
24T09:40:09 S data\Secret Project Data\Secret Project Data\design\space_and_earth.mp4
24T09:40:09 S data\Secret Project Data\Secret Project Data\design\winter_whether_advisory.zip
24T09:40:10 S data\Secret Project Data\Secret Project Data\design\winter_storm.amr
24T09:40:11 S data\Secret Project Data\Secret Project Data\proposal\[secret_project]_detailed_proposal.docx
24T09:40:13 S data\Secret Project Data\Secret Project Data\proposal\[secret_project]_proposal.docx
24T09:47:58 S data\Secret Project Data\Secret Project Data\design\[secret_project]_detailed_design.pptx
24T09:47:58 S data\Secret Project Data\Secret Project Data\final\[secret_project]_final_meeting.pptx
24T09:47:58 S data\Secret Project Data\Secret Project Data\pricing decision\(secret_project)_market_analysis.xlsx
24T09:47:58 S data\Secret Project Data\Secret Project Data\pricing decision\(secret_project)_market_shares.xls
24T09:47:58 S data\Secret Project Data\Secret Project Data\pricing decision\(secret_project)_price_analysis_#1.xlsx
24T09:47:59 S data\Secret Project Data\Secret Project Data\proposal
24T14:48:41 Resignation_Letter_(Iaman_Informant).docx
24T15:52:06 temp
24T15:52:36 temp\IE11-Windows6.1-x64-en-us.exe
24T15:52:47 temp\Chrysanthemum.jpg
24T15:52:47 temp\Hydrangeas.jpg
24T15:52:47 temp\Desert.jpg
24T15:52:47 temp\Lighthouse.jpg
24T15:52:47 temp\Koala.jpg
24T15:52:47 temp\Jellyfish.jpg
24T15:52:47 temp\Tulips.jpg
24T15:52:47 temp\Penguins.jpg
"""
LINKS = tuple(
    f"https://drive.google.com/file/d/{name}/view?usp=sharing"
    for name in ("0Bz0ye6gXtiZaVl8yVU5mWHlGbWc", "0Bz0ye6gXtiZaakx6d3R3c0JmM1U"))


class Mail(NamedTuple):
    """One published message: its own text without the quoted ones, and where each answer saw it."""

    sender: str
    subject: str
    body: tuple[str, ...]
    ost: tuple[str, str] | None
    index: tuple[str, str]
    attachment: str = ""
    index_subject: str = ""


MAILS = (
    Mail("spy", "Hello, Iaman", ("How are you doing?",), ("23T13:29:27", "Inbox"), ("23T13:29:29", "Inbox")),
    Mail("iaman", "RE: Hello, Iaman", ("Successfully secured.",), ("23T14:44:31", "Sent Items"), ("23T14:44:32", "Sent Items")),
    Mail("spy", "Good job, buddy.", ("Good, job.", "I need a more detailed data about this business."),
         ("23T15:14:58", "Inbox"), ("23T15:14:58", "Inbox")),
    Mail("iaman", "Good job, buddy.", ("This is a sample.",), None, ("23T15:19:22", "Sent Items"), "space_and_earth.mp4"),
    Mail("spy", "RE: Good job, buddy.", ("Okay, I got it.", "I'll be in touch."), ("23T15:20:41", "Inbox"), ("23T15:20:41", "Inbox")),
    Mail("spy", "Important request", ("I confirmed it.", "But, I need a more data.", "Do your best."),
         ("23T15:26:22", "Inbox"), ("23T15:26:22", "Inbox")),
    Mail("iaman", "RE: Important request", ("Umm\u2026.. I need time to think.",), ("23T15:27:05", "Sent Items"), ("23T15:27:05", "Sent Items")),
    Mail("iaman", "It's me", ("Use links below,", *LINKS), ("23T16:38:47", "unused area of the OST file"), ("23T16:38:48", "Sent Items")),
    Mail("spy", "RE: It's me", ("I got it.",), ("23T16:41:19", "Deleted Items"), ("23T16:41:19", "Inbox")),
    Mail("spy", "Last request", ("This is the last request.", "I want to get the remaining data."),
         ("24T09:25:57", "Inbox"), ("24T09:25:57", "Inbox")),
    Mail("iaman", "RE: Last request", ("Stop it!", "It is very hard to transfer all data over the internet!"), None, ("24T09:30:11", "Sent Items")),
    Mail("spy", "RE: Last request", ("No problem.", "U can directly deliver storage devices that stored it."), None, ("24T09:33:45", "Inbox")),
    Mail("iaman", "RE: Last request", ("This is the last time..",), ("24T09:35:10", "Deleted Items"), ("24T09:35:10", "Sent Items")),
    Mail("spy", "Watch out!", ("USB device may be easily detected.", "So, try another method."), None, ("24T15:32:42", "Inbox")),
    Mail("iaman", "RE: Watch out!", ("I am trying.",), ("24T15:34:02", "Deleted Items"), ("24T15:34:02", "Sent Items")),
    Mail("iaman", "Done", ("It's done. See you tomorrow.",), ("24T17:05:09", "Deleted Items"), ("24T17:05:10", "Sent Items")),
)
# WHY: time | folder below 'S data' | USN and old name | USN and new name, as in the $UsnJrnl evidence of answer 23.
RENAMES = r"""
23T14:41:40||56306184|[secret_project]_detailed_proposal.docx|56306328|landscape.png
23T14:41:55||56307712|[secret_project]_design_concept.ppt|56307848|space_and_earth.mp4
23T16:30:44||58506640|(secret_project)_pricing_decision.xlsx|58506776|happy_holiday.jpg
23T16:31:02||58510288|[secret_project]_final_meeting.pptx|58510424|do_u_wanna_build_a_snow_man.mp3
24T09:49:51|Secret Project Data\design|59801680|[secret_project]_detailed_design.pptx|59801816|winter_whether_advisory.zip
24T09:50:08|Secret Project Data\design|59802408|[secret_project]_revised_points.ppt|59802544|winter_storm.amr
24T09:50:49|Secret Project Data\design|59803456|[secret_project]_design_concept.ppt|59803592|space_and_earth.mp4
24T09:52:35|Secret Project Data\final|59814352|[secret_project]_final_meeting.pptx|59814488|do_u_wanna_build_a_snow_man.mp3
24T09:52:56|Secret Project Data\pricing decision|59814904|(secret_project)_market_analysis.xlsx|59815040|new_years_day.jpg
24T09:53:08|Secret Project Data\pricing decision|59815232|(secret_project)_market_shares.xls|59815360|super_bowl.avi
24T09:53:38|Secret Project Data\pricing decision|59815536|(secret_project)_price_analysis_#1.xlsx|59815680|my_favorite_movies.7z
24T09:53:52|Secret Project Data\pricing decision|59815968|(secret_project)_price_analysis_#2.xls|59816104|my_favorite_cars.db
24T09:54:05|Secret Project Data\pricing decision|59816312|(secret_project)_pricing_decision.xlsx|59816448|happy_holiday.jpg
24T09:54:23|Secret Project Data\progress|59816880|[secret_project]_progress_#1.docx|59817008|my_smartphone.png
24T09:54:43|Secret Project Data\progress|59817984|[secret_project]_progress_#2.docx|59818112|new_year_calendar.one
24T09:54:52|Secret Project Data\progress|59818320|[secret_project]_progress_#3.doc|59818448|my_friends.svg
24T09:55:08|Secret Project Data\proposal|59818624|[secret_project]_detailed_proposal.docx|59818768|a_gift_from_you.gif
24T09:55:17|Secret Project Data\proposal|59818976|[secret_project]_proposal.docx|59819096|landscape.png
24T09:55:32|Secret Project Data\technical review|59819272|[secret_project]_technical_review_#1.docx|59819416|diary_#1d.txt
24T09:55:42|Secret Project Data\technical review|59819592|[secret_project]_technical_review_#1.pptx|59819736|diary_#1p.txt
24T09:55:53|Secret Project Data\technical review|59819912|[secret_project]_technical_review_#2.docx|59820056|diary_#2d.txt
24T09:56:09|Secret Project Data\technical review|59823280|[secret_project]_technical_review_#2.ppt|59823424|diary_#2p.txt
24T09:56:14|Secret Project Data\technical review|59823600|[secret_project]_technical_review_#3.doc|59823744|diary_#3d.txt
24T09:56:20|Secret Project Data\technical review|59823920|[secret_project]_technical_review_#3.ppt|59824064|diary_#3p.txt
"""
FOLDERS = rf"""
24T10:00:19 {STICK}
24T10:01:11 {STICK}\technical review
24T10:01:14 {STICK}\proposal
24T10:01:15 {STICK}\progress
24T10:01:17 {STICK}\pricing decision
24T10:01:29 {STICK}\design
24T16:54:07 {STICK}
24T16:54:07 {STICK}\progress
24T10:01:29 {STICK}\design\winter_whether_advisory.zip
23T16:24:01 {SHARE}\Common Data
23T16:24:08 {SHARE}\Past Projects
23T16:24:12 {SHARE}\Secret Project Data\design
23T16:24:15 {SHARE}\Secret Project Data\pricing decision
23T16:24:16 {SHARE}\Secret Project Data\final
23T16:24:18 {SHARE}\Secret Project Data\technical review
23T16:24:20 {SHARE}\Secret Project Data\proposal
23T16:24:27 {SHARE}\Secret Project Data\progress
23T16:27:24 V:\Secret Project Data
23T16:27:29 V:\Secret Project Data\final
23T16:28:17 {SHARE}\Secret Project Data
23T16:28:17 {SHARE}\Secret Project Data\pricing decision
24T09:47:54 {SHARE}
24T09:47:54 {SHARE}\Past Projects
"""
PRICING = SHARE + r"\Secret Project Data\pricing decision"
OPENED = rf"""
26 JumpList 24T10:01:23 {STICK}\design\winter_whether_advisory.zip
26 JumpList 24T10:01:29 {STICK}\design\winter_whether_advisory.zip\ppt
27 JumpList 23T16:26:53 {PRICING}
27 Windows-LNK 23T16:26:54 {PRICING}
27 JumpList 23T16:27:33 V:\Secret Project Data\final
27 Windows-LNK 23T16:27:33 V:\Secret Project Data\final
28 JumpList 23T16:26:53 {PRICING}\(secret_project)_pricing_decision.xlsx
28 Windows-LNK 23T16:26:53 {PRICING}\(secret_project)_pricing_decision.xlsx
28 Office-LNK 23T16:26:53 {PRICING}\(secret_project)_pricing_decision.xlsx
28 Office-registry 23T16:26:56 {PRICING}\(secret_project)_pricing_decision.xlsx
28 JumpList 23T16:27:33 V:\Secret Project Data\final\[secret_project]_final_meeting.pptx
28 Windows-LNK 23T16:27:33 V:\Secret Project Data\final\[secret_project]_final_meeting.pptx
28 Office-LNK 23T16:27:37 V:\Secret Project Data\final\[secret_project]_final_meeting.pptx
28 Office-registry 23T16:27:37 V:\Secret Project Data\final\[secret_project]_final_meeting.pptx
35 JumpList 24T16:44:13 D:\de\winter_whether_advisory.zip
35 JumpList 24T16:44:14 D:\de\winter_whether_advisory.zip\ppt
35 JumpList 24T16:44:16 D:\de\winter_whether_advisory.zip\ppt\slides
35 JumpList 24T16:44:18 D:\de\winter_whether_advisory.zip\ppt\slideMasters
35 Windows-LNK 24T16:44:18 D:\de\winter_whether_advisory.zip
35 Windows-LNK 24T17:01:10 D:\Penguins.jpg
35 Windows-LNK 24T17:01:12 D:\Koala.jpg
35 Windows-LNK 24T17:01:14 D:\Tulips.jpg
"""
CLOUD_PATHS = (
    (r"C:\Program Files (x86)\Google\Drive", {}), (r"C:\User\informant\AppData\Google\Drive\user_default", {}),
    (r"C:\User\informant\AppData\Google\Drive\user_default\sync_config.db", {"is_deleted": True}),
    (r"C:\User\informant\AppData\Google\Drive\user_default\snapshot.db", {"is_deleted": True}),
    (r"C:\User\informant\AppData\Google\Drive\user_default\sync_log.log", {}),
    (r"C:\User\informant\Downloads\googledrivesync.exe", {}), (r"C:\User\informant\Downloads\icloudsetup.exe", {}),
)
# WHY: name, modified time printed in answer 30, size and mtime of the log line that the answer quotes as evidence.
CLOUD_FILES = (
    ("happy_holiday.jpg", "2015-01-30T11:49:20", 440517, 1422563714),
    ("do_u_wanna_build_a_snow_man.mp3", "2015-01-29T15:35:14", 6844294, 1422636560),
)
BURNS = (
    ("24T15:47:47", "24T15:47:47", "DAT67383.tmp DAT34216.tmp FIL39751.tmp POST39751.tmp"),
    ("24T15:56:11", "24T15:56:01", "DAT32224.tmp DAT08538.tmp FIL66692.tmp POST66692.tmp"),
    ("24T16:24:46", "24T16:24:19", "DAT67829.tmp DAT74017.tmp FIL51898.tmp POST51898.tmp"),
    ("24T16:41:21", "24T16:41:21", "DAT85234.tmp DAT11399.tmp FIL61821.tmp POST61821.tmp"),
)
BURNED = tuple(folder + "\\" + name for folder, names in (
    ("de", "winter_storm.amr winter_whether_advisory.zip"),
    ("pd", "my_favorite_cars.db my_favorite_movies.7z new_years_day.jpg super_bowl.avi"),
    ("prog", "my_friends.svg my_smartphone.png new_year_calendar.one"), ("prop", "a_gift_from_you.gif landscape.png"),
    ("tr", "diary_#1d.txt diary_#1p.txt diary_#2d.txt diary_#2p.txt diary_#3d.txt diary_#3p.txt"),
) for name in names.split())
RESIGNATION = DESKTOP + "Resignation_Letter_(Iaman_Informant)"
RECYCLED = r"""
$I40295N 24T15:51:47 prop
$IXWGVWC 24T15:51:47 prog
$I55Z163 24T15:51:47 pd
$I9M7UMY 24T15:51:47 tr
$I508CBB.jpg 24T16:11:42 Hydrangeas.jpg
$I8YP3XK.jpg 24T16:11:42 Jellyfish.jpg
$IDOI3HE.jpg 24T16:11:42 Tulips.jpg
$IFVCH5V.jpg 24T16:11:42 Penguins.jpg
$II3FM2A.jpg 24T16:11:42 Desert.jpg
$IIQGWTT.ini 24T16:11:42 desktop.ini
$IJEMT64.exe 24T16:11:42 IE11-Windows6.1-x64-en-us.exe
$IKXD1U3.jpg 24T16:11:42 Chrysanthemum.jpg
$IU3FKWI.jpg 24T16:11:42 Koala.jpg
$IX538VH.jpg 24T16:11:42 Lighthouse.jpg
"""
WIPED = ("Chrysanthemum.jpg", "Desert.jpg", "Hydrangeas.jpg", "IE11-Windows6.1-x64-en-us.exe", "Jellyfish.jpg",
         "Koala.jpg", "Lighthouse.jpg", "Penguins.jpg", "Tulips.jpg", "temp")


class Dispute(NamedTuple):
    """Why a published value is not the value of the evidence; `holds` replaces it for a second check."""

    published: str
    evidence: str
    reason: str
    holds: dict[str, Any]


DISPUTED: dict[tuple[str, str], Dispute] = {
    ("Partitions", "partition 1"): Dispute(
        "not bootable", "MBR entry 1 has the active flag", "answer 2 has the mark one line too low", {"boot_flag": True}),
    ("Partitions", "partition 2"): Dispute(
        "bootable", "MBR entry 2 has no active flag", "answer 2 has the mark one line too low", {"boot_flag": False}),
    ("Accounts", "ITechTeam"): Dispute(
        "no login failure time", "SAM, F value of RID 1002, offset 0x28: 2015-03-22 10:53:02 (UTC-5)",
        "the account has a failure time, 10 ms after the published one of admin11", {"last_failed_logon_at": at("22T10:53:02", 5)}),
    ("Installed programs", "Google Drive"): Dispute(
        "Google Inc.", "SOFTWARE, Uninstall key: Publisher 'Google, Inc.'", "the comma is left out", {"publisher": "Google, Inc."}),
    ("Installed programs", "Microsoft .NET Framework 4"): Dispute(
        r"path ...\v4.0.30319", r"SOFTWARE, Uninstall key: InstallLocation ...\v4.0.30319\SetupCache\Client",
        "the answer gives a folder two levels above the registered one",
        {"install_location": r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\SetupCache\Client"}),
    ("Execution, ShimCache", r"23T15:56:33 C:\Users\informant\Downloads\icloudsetup.exe"): Dispute(
        "15:56:33", "SYSTEM, AppCompatCache: 15:56:53", "typing error, 33 for 53", {"timestamp": at("23T15:56:53")}),
    ("Execution, MuiCache", MUICACHE[0]): Dispute(
        "iexplorer.exe", "UsrClass.dat, MuiCache: value name ends with iexplore.exe", "typing error",
        {"path": r"C:\Program Files\Internet Explorer\iexplore.exe"}),
    ("Logon and power events", "4637 25T10:45:59"): Dispute(
        "4637", "Security.evtx: event 4634 at that time", "typing error; the answer itself names 4634 as logoff", {"event_id": 4634}),
    ("Browser pages", "22T11:09:01 IE8 http://windows.microsoft.com/en-us/internet-explorer/ie-8-welcome"): Dispute(
        "11:09:01", "WebCacheV01.dat: 11:09:21; answer 44 has 11:09:22",
        "11:09:01 is the time of another link, which led to msn.com; this page came 20 seconds later", {"timestamp": at("22T11:09:21")}),
    ("Browser pages", "22T11:09:47 IE8 https://www.google.com/"): Dispute(
        "https://www.google.com/", "WebCacheV01.dat: https://www.google.com/search at that time", "the address is cut short",
        {"url": "https://www.google.com/search"}),
    ("Browser pages", "24T11:23:16 Chrome https://news.google.com/news/section?pz=1&cf=all&ned=us&topic=tc"
     "&siidp=e6116f8175cb189b8dd7fd58ef6bc922ec04&ar=1427212899"): Dispute(
        "...&ar=1427212899", "Chrome History: the address without '&ar=' at 11:23:16, the one with it at 12:01:39",
        "address of one visit with the time of another",
        {"url": "https://news.google.com/news/section?pz=1&cf=all&ned=us&topic=tc&siidp=e6116f8175cb189b8dd7fd58ef6bc922ec04"}),
    ("Browser searches", "23T14:02:09 Chrome data leakage method"): Dispute(
        "data leakage method", "Chrome History: data leakage methods", "the address in the same answer has 'methods'",
        {"term": "data leakage methods"}),
    ("Mail account", "OST path"): Dispute(
        r"AppData\Local\Microsoft\Office", r"file list: AppData\Local\Microsoft\Outlook",
        "the registry value quoted in the same answer has Outlook",
        {"path": HOME + r"AppData\Local\Microsoft\Outlook\iaman.informant@nist.gov.ost"}),
    ("Mail messages in Windows.edb", "23T15:19:22 Good job, buddy. / This is a sample."): Dispute(
        "Good job, buddy.", "Windows.edb: RE: Good job, buddy.", "the quotation in the next mail of the answer has 'RE:'",
        {"subject": "RE: Good job, buddy."}),
    ("Files opened (LNK, jump lists, Office)", rf"Office-LNK 23T16:26:53 {PRICING}\(secret_project)_pricing_decision.xlsx"): Dispute(
        "16:26:53", "$MFT: the LNK file was made at 16:26:53 and changed at 16:26:56",
        "the other nine LNK times of the answers are the change time", {"timestamp": at("23T16:26:56")}),
    ("Cloud service traces", CLOUD_PATHS[1][0]): Dispute(
        r"\User\informant\AppData\Google", r"file list: \Users\informant\AppData\Local\Google", "'Local' and an 's' are left out",
        {"path": HOME + r"AppData\Local\Google\Drive\user_default"}),
    ("Cloud service traces", CLOUD_PATHS[4][0]): Dispute(
        r"\User\informant\AppData\Google", r"file list: \Users\informant\AppData\Local\Google", "'Local' and an 's' are left out",
        {"path": HOME + r"AppData\Local\Google\Drive\user_default\sync_log.log"}),
    ("Cloud service traces", CLOUD_PATHS[5][0]): Dispute(
        r"\User\informant", r"file list: \Users\informant", "an 's' is left out", {"path": HOME + r"Downloads\googledrivesync.exe"}),
    ("Cloud service traces", CLOUD_PATHS[6][0]): Dispute(
        r"\User\informant", r"file list: \Users\informant", "an 's' is left out", {"path": HOME + r"Downloads\icloudsetup.exe"}),
    **{("Google Drive log", f"deleted {name}"): Dispute(
        printed.replace("T", " "), f"sync_log.log line quoted in the answer: mtime={mtime}",
        "the modified times of the two files are swapped; answer 49 has them right",
        {"file_modified_at": datetime.fromtimestamp(mtime, timezone.utc)})
       for name, printed, _, mtime in CLOUD_FILES},
    **{("CD burning, event log", stamp): Dispute(
        "event 113", "System.evtx: event 133 of the source cdrom at that time", "typing error", {"event_id": 133})
       for stamp, _, _ in BURNS},
    ("Thumbnail cache files", "thumbcache_64.db"): Dispute(
        "thumbcache_64.db", "file list: thumbcache_96.db; there is no thumbcache_64.db", "Windows 7 has the sizes 32, 96, 256 and 1024",
        {"path": HOME + r"AppData\Local\Microsoft\Windows\Explorer\thumbcache_96.db"}),
}


def lines(table: str, fields: int) -> list[list[str]]:
    return [line.split(" ", fields - 1) for line in table.strip().splitlines()]


# WHY: question, number of published values, reason; these have no comparable row or repeat an artifact scored elsewhere.
NOT_COMPARED = (
    (1, 8, "hashes of the images of media 2 and 3: a run of the PC image does not hold them"),
    (6, 8, "NT hashes and passwords: the run never prints them"),
    (9, 1, "device name: the interface row has the connection name only"),
    (11, 1, "display name in MuiCache: the row holds value names, not data"),
    (13, 1, "Chrome version: the same value as the installed program of answer 10"),
    (15, sum(browser != "Chrome" for _, browser, _ in lines(VISITS, 3)), "Internet Explorer version of a visit: the row names the browser only"),
    (16, sum(browser != "Chrome" for _, browser, _ in lines(SEARCHES, 3)), "Internet Explorer version of a search: the row names the browser only"),
    (18, 1, "mail program: no row says which program handled the mail"),
    (21, sum(mail.ost is not None and mail.sender == "iaman" for mail in MAILS), "sender address of sent mails: the OST holds the Exchange name; the name is compared"),
    (23, 48, "folder of the renamed files: the row holds the name, which the answer accepts; a folder in the row is compared"),
    (32, 1, "burning method: a conclusion, not a value of a row"),
    (33, 2, "formatting and copying seen in the image of medium 3: not part of this run"),
    (34, 3, "Penguins.jpg, Koala.jpg and Tulips.jpg in the burn folder: the same paths as in answer 51"),
    (37, 1, "printed to XPS: a conclusion, not a value of a row"),
    (39, 6, "thumbnails: the answer consists of pictures"),
    (43, 3, "browser history, Outlook and user files in the index: scored one by one for answers 44 to 46"),
    (45, len(MAILS), "sender address: the index holds the display name, which is compared"),
    (48, 12, "times, size and format of three files in the shadow copy: the run does not read its content"),
    (49, 22, "two deleted SQLite records in the shadow copy: the run does not read its content"),
    (52, 30, "ten searches, downloads and program starts, seven deleted mails and one file listed twice: scored for answers 11, 15, 21, 45; "
             "folders of twelve wiped or deleted files: the row holds the name"),
    (53, 51, "path, format and size of 17 files on medium 2: not part of this run"),
    (54, 1, "action on medium 2: not part of this run"),
    (55, 52, "17 files copied to medium 2 and one path of it: not part of this run"),
    (56, 50, "name, format and size of 17 files on medium 3: not part of this run"),
    (57, 3, "actions on medium 3: not part of this run"),
    (58, 3, "questions 58 to 60: the answers are a narrative and a diagram"),
)


def text(value: object) -> str:
    """Spelling that does not count as a difference: case, spaces, quotes, separators of a path."""
    plain = unicodedata.normalize("NFKC", str(value)).replace("\u2019", "'").replace("/", "\\")
    return " ".join(re.sub(r"(?<!^)\\+", r"\\", plain).split()).rstrip("\\").casefold()


def near(value: object, expected: datetime, seconds: float = 2) -> bool:
    """The answers print whole seconds, cut or rounded; two records of one event can differ by one more."""
    try:
        stamp = datetime.fromisoformat(str(value))
    except ValueError:
        return False
    if (stamp.tzinfo is None) != (expected.tzinfo is None):
        return False
    return abs(stamp - expected) <= timedelta(seconds=seconds)


def nearest(value: object, stamps: list[datetime]) -> datetime | None:
    """The published time that a row belongs to, or None when no published time is near."""
    close = [stamp for stamp in stamps if near(value, stamp)]
    return min(close, key=lambda stamp: abs(stamp - datetime.fromisoformat(str(value)))) if close else None


def agrees(value: object, expected: object) -> bool:
    if isinstance(expected, Like):
        return expected.test(value)
    if isinstance(expected, datetime):
        return near(value, expected)
    if expected == "":
        return not value
    if isinstance(expected, str):
        return isinstance(value, str) and text(value) == text(expected)
    return value == expected


def differences(row: Row, expected: Row) -> list[str]:
    def shown(value: object) -> str:
        return value.published if isinstance(value, Like) else str(value) if isinstance(value, datetime) else repr(value)[:200]

    return [f"{key}: published {shown(want)}, run {shown(row.get(key))}"
            for key, want in expected.items() if not agrees(row.get(key), want)]


def compare(rows: Iterable[Row], one: Row | None = None, each: Row | None = None) -> tuple[str, list[str]]:
    """One row must hold all of `one`; no row may contradict `each`, the values of a single object."""
    rows = list(rows)
    if not rows:
        return "missing", []
    best = min((differences(row, one or {}) for row in rows), key=len)
    contradiction = next(filter(None, (differences(row, each or {}) for row in rows)), [])
    return ("wrong" if best or contradiction else "found"), best + contradiction


class Item(NamedTuple):
    group: str
    item: str
    result: str
    question: int
    differs: list[str]
    disputed: bool


Rows = Iterable[Row] | Callable[[Row], Iterable[Row]]


def item(question: int, group: str, name: str, rows: Rows, *, one: Row | None = None, each: Row | None = None) -> Item:
    """Grade one published answer. A callable `rows` selects the rows of the object from the wanted values."""
    def check(change: Row) -> tuple[str, list[str]]:
        single = {key: change.get(key, value) for key, value in (one or {}).items()}
        every = {key: change.get(key, value) for key, value in (each or {}).items()}
        return compare(rows({**single, **every}) if callable(rows) else rows, single, every)

    rows = rows if callable(rows) else list(rows)
    result, differs = check({})
    dispute = DISPUTED.get((group, name))
    disputed = result != "found" and dispute is not None and check(dispute.holds)[0] == "found"
    return Item(group, name, result, question, differs, disputed)


def leaf(path: object) -> str:
    return re.split(r"[\\/]", str(path or "").rstrip("\\/"))[-1].casefold()


def in_image(path: object) -> str:
    """Path on the disk of a file in the extraction folder of the run."""
    return "C:\\" + re.split(r"[\\/]_e01[\\/]fs[\\/]", str(path or ""))[-1].replace("/", "\\")


def full_path(value: object) -> str:
    for short, long in (("%SYSTEM32%", r"C:\Windows\System32"), ("%PROGRAMFILES%", r"C:\Program Files"),
                        ("%PROGRAMFILES(X86)%", r"C:\Program Files (x86)")):
        value = str(value or "").replace(short, long)
    return re.sub(r"^\\DEVICE\\HARDDISKVOLUME\d+", "C:", str(value))


def address(value: object) -> str:
    """Decoded URL: a browser stores a blank as '+', '%20' or as it is."""
    return unquote_plus(str(value or "")).casefold()


def party(name: str) -> Like:
    """WHY: Exchange evidence holds the SMTP address of a person or only the display name."""
    def test(value: object) -> bool:
        found = re.search(r"[\w.]+@[\w.]+", str(value or ""))
        return found[0].casefold() == PEOPLE[name] if found else str(value or "").split("<")[0].strip().casefold() == name

    return Like(PEOPLE[name], test)


def informant(row: Row) -> bool:
    return "\\users\\informant\\" in str(row["_path"]).replace("/", "\\").casefold()


class Run:
    """Read the needed row types of a run once. Backup hives (RegBack) are not current state."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def rows(self, provider: str, *types: str) -> Iterator[Row]:
        head = self.root / "artifacts" / f"rapidtriage-artifacts-{provider}.json"
        payload = json.loads(head.read_text(encoding="utf-8"))
        for row in iter_payload_records(payload, payload_path=head):
            if (not types or row["artifact_type"] in types) and "regback" not in row["path"].casefold():
                yield {**row["details"], "_type": row["artifact_type"], "_path": row["path"]}

    @cached_property
    def image(self) -> Row:
        return json.loads((self.root / "rapidtriage-e01.json").read_text(encoding="utf-8"))

    @cached_property
    def registry(self) -> dict[str, list[Row]]:
        wanted = ("windows-os-version", "windows-timezone", "windows-computer-name", "windows-control-set",
                  "windows-network-interface", "registry-network-share", "registry-user-activity", "windows-usb-device",
                  "windows-installed-program", "windows-mounted-device", "windows-backup-exclusion",
                  "windows-service-config", "registry-office-mru", "registry-key-tree-node")
        keys = re.compile(r"\\Shell\\MuiCache$|\\Explorer\\CD Burning$|-1000\\Software\\Google\\Drive$|_Classes\\GoogleDrive\.\w+$")
        table = defaultdict(list)
        for row in self.rows("windows-registry", *wanted):
            if row["_type"] != "registry-key-tree-node" or (informant(row) and keys.search(row["key_path"])):
                table[row["_type"]].append(row)
        return table

    @cached_property
    def visits(self) -> list[Row]:
        """History, visit, search and download rows of the suspect with their address and search term."""
        table = []
        for row in self.rows("browser", "browser-history", "browser-visit", "browser-search", "browser-download"):
            url = str(row.get("url") or row.get("source_url") or "")
            terms = re.findall(r"[?&#]q=([^&#]*)", url)
            if row.get("user") == "informant":
                table.append({"family": "Chrome" if row.get("browser") == "chrome" else "IE", "url": url, "timestamp": row.get("timestamp"),
                              "term": row.get("term") or (unquote_plus(terms[-1]) if terms else "")})
        return table

    @cached_property
    def index(self) -> dict[str, list[Row]]:
        table = defaultdict(list)
        for row in self.rows("windows-search-index"):
            table[row["_type"]].append(row)
        return table

    @cached_property
    def filesystem(self) -> dict[str, list[Row]]:
        table = defaultdict(list)
        for row in self.rows("windows-filesystem", "usn-record", "recycle-bin-entry", "vss-shadow-copy", "mft-record"):
            table[row["_type"]].append(row)
        return table

    @cached_property
    def listing(self) -> list[Row]:
        payload = json.loads((self.root / "rapidtriage-files.json").read_text(encoding="utf-8"))
        table = {row["relative_path"]: row for key in ("candidates", "inventory") for row in payload[key]}
        return [{**row, "path": "C:\\" + path.replace("/", "\\")} for path, row in table.items()]

    @cached_property
    def paths(self) -> dict[str, list[Row]]:
        """File rows, and folders that hold a listed file, by the last part of the path."""
        table = defaultdict(list)
        folders = set()
        for row in self.listing:
            table[leaf(row["path"])].append(row)
            folder = row["path"].rpartition("\\")[0]
            while folder not in folders and "\\" in folder:
                folders.add(folder)
                table[leaf(folder)].append({"path": folder})
                folder = folder.rpartition("\\")[0]
        return table

    def located(self, wanted: Row) -> list[Row]:
        """Rows with the wanted file name; other users have files of the same name, which are other objects."""
        rows = self.paths[leaf(wanted["path"])]
        if not re.match(r"c:\\users?\\", text(wanted["path"])):
            return rows
        return [row for row in rows if "\\users\\informant\\" in row["path"].casefold()]


def mail_rows(rows: Iterable[Row]) -> list[Row]:
    table = []
    for row in rows:
        table.append({
            "subject": row.get("subject"), "from": row.get("from"), "to": row.get("to"), "date": row.get("date"),
            "folder": re.split(r"[\\/]", str(row.get("folder") or ""))[-1],
            "attachments": ", ".join(entry["filename"] for entry in row.get("attachments") or ()),
            "body": text(row.get("body_excerpt") or row.get("body_preview") or "")})
    return table


def mail_items(question: int, group: str, rows: list[Row], place: Callable[[Mail], tuple[str, str] | None]) -> Iterator[Item]:
    for mail in MAILS:
        if (seen := place(mail)) is None:
            continue
        stamp, folder = seen
        parts = [text(part) for part in mail.body]

        # WHY: a reply quotes older mails below its own text, so the evidence of a mail is a body that starts with its text.
        def same_text(value: object, parts: list[str] = parts) -> bool:
            return str(value).startswith(parts[0]) and all(part in str(value) for part in parts)

        other = "iaman" if mail.sender == "spy" else "spy"
        # WHY: the text identifies the message in the evidence, so a changed subject is graded wrong and not missing.
        found = [row for row in rows if same_text(row["body"])] or [
            row for row in rows if text(row["subject"]) == text(mail.subject)]
        if folder.startswith("unused"):
            found = [row for row in found if same_text(row["body"])]
        yield item(question, group, f"{stamp} {mail.subject} / {mail.body[0]}", found, one={
            "date": at(stamp), "from": party(mail.sender), "to": party(other), "subject": mail.subject,
            "body": Like(mail.body[0], same_text), "attachments": mail.attachment,
            **({} if folder.startswith("unused") else {"folder": folder})})


def grade(run: Run) -> Iterator[Item]:
    yield from grade_system(run)
    yield from grade_execution(run)
    yield from grade_browser(run)
    yield from grade_mail(run)
    yield from grade_files(run)
    yield from grade_cloud(run)


def grade_system(run: Run) -> Iterator[Item]:
    """One disk has one system, zone and name, so `each` row must agree."""
    registry = run.registry
    stored = run.image["source_integrity"].get("stored_acquisition_hashes")
    yield item(1, "Image hashes", "PC image", [stored] if stored else [], each=IMAGE_HASHES)
    for number, start, sectors, size, active in ((1, 2048, 204800, "100.0 MB", False), (2, 206848, 41734144, "19.9 GB", True)):
        unit = 2**20 if size.endswith("MB") else 2**30
        yield item(2, "Partitions", f"partition {number}",
                   [row for row in run.image["partition_table"] if row["partition_number"] == number - 1], each={
            "start_sector": start, "sector_count": sectors, "filesystem_guess": "ntfs", "boot_flag": active,
            "size_bytes": Like(size, lambda value, unit=unit, size=size: f"{value / unit:.1f}" == size.split()[0])})
    yield item(3, "System", "operating system", registry["windows-os-version"], each={
        "product_name": "Windows 7 Ultimate", "current_version": "6.1", "current_build": "7601", "registered_owner": "informant",
        "system_root": r"C:\Windows", "install_date": at("22T14:34:26", 0)})
    yield item(4, "System", "time zone", registry["windows-timezone"], each={
        "time_zone_key_name": "Eastern Standard Time", "bias_minutes": 300, "daylight_bias_minutes": -60})
    yield item(5, "System", "computer name", registry["windows-computer-name"], each={
        "computer_name": "INFORMANT-PC", "tcpip_hostname": "INFORMANT-PC"})
    yield item(8, "System", "last shutdown", registry["windows-control-set"], each={"last_shutdown_at": at("25T11:31:05")})
    yield item(9, "System", "DHCP interface", [row for row in registry["windows-network-interface"] if row.get("dhcp_ip_address")], each={
        "dhcp_ip_address": "10.11.11.129", "dhcp_subnet_mask": "255.255.255.0", "dhcp_name_server": "10.11.11.2",
        "dhcp_domain": "localdomain", "dhcp_default_gateway": "10.11.11.2", "dhcp_enabled": True, "dhcp_server": "10.11.11.254"})
    yield item(13, "System", "Internet Explorer version", registry["windows-os-version"], each={"internet_explorer_version": "11.0.9600.17691"})

    # WHY: a RID names one account of the SAM hive, so a second row with another value contradicts the evidence.
    accounts = list(run.rows("windows-os-account", "windows-sam-account"))
    for name, rid, count, made, last, failed in ACCOUNTS:
        yield item(6, "Accounts", name, [row for row in accounts if str(row["rid"]) == str(rid)], each={
            "user_name": name, "logon_count": count, "account_disabled": False, "names_key_last_written_at": at(made, 5),
            "last_logon_at": at(last, 5) if last else "", "last_failed_logon_at": at(failed, 5) if failed else ""})
    latest = max((str(row.get("last_logon_at") or "") for row in accounts), default="")
    yield item(7, "Accounts", "last user to log on", [row for row in accounts if row.get("last_logon_at") == latest],
               each={"user_name": "informant"})

    # WHY: the evidence has several Uninstall keys for one program; all share the version and publisher, one has the time and path.
    for stamp, name, version, publisher, path in PROGRAMS:
        yield item(10, "Installed programs", name,
                   [row for row in registry["windows-installed-program"] if str(row.get("display_name")).startswith(name)],
                   one={"timestamp": at(stamp, 5), **({"install_location": path} if path else {})},
                   each={"display_version": version, "publisher": publisher})

    setup = list(run.rows("windows-system", "usb-setupapi-device"))
    for serial, first, again in USB:
        yield item(22, "USB devices", f"{serial} in the registry",
                   [row for row in registry["windows-usb-device"] if str(row["serial_number"]).startswith(serial)],
                   each={"friendly_name": "SanDisk Cruzer Fit USB Device", "first_install_at": at(first), "key_last_written_at": at(again)})
        # WHY: setupapi.dev.log has local timestamps without a zone, one section for the USB device and one for the disk.
        yield item(22, "USB devices", f"{serial} in setupapi.dev.log",
                   [row for row in setup if str(row.get("serial_number")).startswith(serial)],
                   each={"first_install_at": at(first).replace(tzinfo=None)})
    yield item(22, "USB devices", "volume name of the second stick",
               [row for row in registry["windows-mounted-device"] if row.get("mount_kind") == "volume-label" and row.get("drive_letter") == "E:"],
               each={"volume_label": "IAMAN $_@", "key_last_written_at": at("24T09:58:34")})
    yield item(24, "Network drive", "Run dialog",
               [row for row in registry["registry-user-activity"] if row.get("user_activity_category") == "run-dialog-mru"],
               one={"activity_value": SHARE, "timestamp": at("23T16:23:28")})
    yield item(24, "Network drive", "Map Network Drive",
               [row for row in registry["registry-network-share"] if row.get("source_kind") == "map-network-drive-mru"],
               one={"share_path": SHARE, "timestamp": at("23T16:26:04")})
    yield item(42, "Windows Search", "service starts by itself",
               [row for row in registry["windows-service-config"] if row.get("service_name") == "WSearch"], each={"autostart": True})
    yield item(42, "Windows Search", "index database", [{"path": in_image(row["_path"])} for row in run.index["windows-search-edb-file"]],
               each={"path": r"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb"})
    yield item(47, "Volume shadow copy", "store, time, size and identifiers", run.filesystem["vss-shadow-copy"], each={
        "store_identifier": "9b365826-d2ef-11e4-b734-000c29ff2429", "shadow_copy_created_at": at("25T10:57:27"),
        "store_file_size_bytes": 335544320, "shadow_copy_identifier": "8f1a2a2d-ce6b-42a5-b92b-f13e65d9c2cb",
        "shadow_copy_set_identifier": "56e43eb5-ac18-4f06-a521-1e17712b7ced",
        "store_file_path": Like("System Volume Information\\{store}{3808876b-c176-4e48-b7ae-04046e6cc752}", lambda value: text(value).endswith(
            r"\system volume information\{9b365826-d2ef-11e4-b734-000c29ff2429}{3808876b-c176-4e48-b7ae-04046e6cc752}"))})
    excluded = r"$UserProfile$\AppData\Local\Microsoft\Outlook\*.ost"
    yield item(50, "Volume shadow copy", "OutlookOST is excluded",
               [row for row in registry["windows-backup-exclusion"] if row.get("value_name") == "OutlookOST"],
               each={"excluded_paths": Like(excluded, lambda value: [text(path) for path in value or ()] == [text(excluded)])})


def grade_execution(run: Run) -> Iterator[Item]:
    # WHY: Windows keeps one prefetch file for a path and start folder; the evidence has one row, so each must agree.
    prefetch = [{**row, "path": full_path(row.get("executable_reference_path"))} for row in run.rows("windows-prefetch", "prefetch-file")]
    for stamp, count, path in lines(PREFETCH, 3):
        named = [row for row in prefetch if str(row["header_executable_name"]).casefold() == leaf(path)[:29]]
        yield item(11, "Execution, Prefetch", path, [row for row in named if text(row["path"]) == text(path)] or named,
                   each={"path": path, "run_count": int(count), "last_run_at": at(stamp)})
    # WHY: UserAssist has one registry value for a program and user, so each row of the evidence must agree.
    assist = [{**row, "path": full_path(row.get("display_path"))}
              for row in run.rows("windows-execution", "userassist-schema-entry") if informant(row)]
    for stamp, count, path in lines(USERASSIST, 3):
        named = [row for row in assist if leaf(row["path"]) == leaf(path)]
        yield item(11, "Execution, UserAssist", path, [row for row in named if text(row["path"]) == text(path)] or named, each={
            "path": path, "run_counter": 0 if count == "N/A" else int(count), "timestamp": "" if stamp == "N/A" else at(stamp)})
    # WHY: ShimCache may hold a path again with another file timestamp, so one matching row is enough.
    shim = list(run.rows("windows-execution", "shimcache-schema-entry"))
    for stamp, path in lines(SHIMCACHE, 2):
        named = [row for row in shim if leaf(row["executable_path"]) == leaf(path)]
        yield item(11, "Execution, ShimCache", f"{stamp} {path}", [row for row in named if text(row["executable_path"]) == text(path)] or named,
                   one={"executable_path": path, "timestamp": at(stamp)})
    names = [{"path": value} for row in run.registry["registry-key-tree-node"] if row["key_path"].endswith("MuiCache")
             for value in row["value_names"]]
    for path in MUICACHE:
        yield item(11, "Execution, MuiCache", path,
                   lambda want: [row for row in names if leaf(row["path"]) == leaf(want["path"])], one={"path": path})

    # WHY: other events with the same ID are other events. Each evidence row belongs to the nearest published timestamp,
    # so one row cannot answer two items, and a row that no answer names can stand for the one with a wrong time.
    log = [{**row, "event_id": int(row["event_id"])} for row in run.rows("eventlog", "eventlog-event") if str(row.get("event_id")).isdigit()]
    security = [row for row in log if row["event_id"] in {*EVENTS, 4634} and row["channel"] == "Security"]
    for number, stamps in EVENTS.items():
        published = [at(stamp) for stamp in stamps.split()]
        for stamp in stamps.split():
            def own(want: Row, stamp: str = stamp, published: list[datetime] = published) -> list[Row]:
                return [row for row in security if row["event_id"] == want["event_id"] and nearest(row["timestamp"], published) in (None, at(stamp))]

            yield item(12, "Logon and power events", f"{number} {stamp}", own, one={"event_id": number, "timestamp": at(stamp)})

    cdrom = [row for row in log if row["channel"] == "System" and row.get("provider_name") == "cdrom"]
    journal = defaultdict(list)
    for row in run.filesystem["usn-record"]:
        journal[leaf(row["file_name"])].append(row)
    for stamp, begun, names_ in BURNS:
        yield item(33, "CD burning, event log", stamp, cdrom, one={"event_id": 113, "timestamp": at(stamp)})
        files = names_.split()
        # WHY: the $UsnJrnl timestamp of the answer is the one of the first DAT file; the others follow within the burn.
        rows = [{"files": sorted(name for name in files if journal[name.casefold()]), "timestamp": row["timestamp"]}
                for row in journal[files[0].casefold()]]
        yield item(33, "CD burning, $UsnJrnl", f"{begun} {names_}", rows, one={"files": sorted(files), "timestamp": at(begun)})
    yield item(33, "CD burning, registry", "burning option chosen",
               [row for row in run.registry["registry-key-tree-node"] if row["key_path"].endswith("CD Burning")],
               each={"last_written_at": at("24T16:53:16")})


def grade_browser(run: Run) -> Iterator[Item]:
    for path in BROWSER_PATHS:
        yield item(14, "Browser history paths", path, run.located, one={"path": HOME + path})
    # WHY: a page has a row for each visit and store, so the evidence needs one row with the published timestamp.
    for stamp, browser, url in lines(VISITS, 3):
        family = "Chrome" if browser == "Chrome" else "IE"

        def same_page(want: Row, family: str = family) -> list[Row]:
            page = address(want["url"])
            cut = page.endswith("-")
            return [{**row, "url": want["url"]} for row in run.visits if row["family"] == family and (
                address(row["url"]).startswith(page) if cut else address(row["url"]) == page)]

        yield item(15, "Browser pages", f"{stamp} {browser} {url}", same_page, one={"url": url, "timestamp": at(stamp)})
    for stamp, browser, term in lines(SEARCHES, 3):
        family = "Chrome" if browser == "Chrome" else "IE"

        def same_term(want: Row, family: str = family) -> list[Row]:
            return [row for row in run.visits if row["family"] == family and text(row["term"]) == text(want["term"])]

        yield item(16, "Browser searches", f"{stamp} {browser} {term}", same_term, one={"term": term, "timestamp": at(stamp)})
    yield item(17, "Explorer search", "secret",
               [row for row in run.registry["registry-user-activity"] if row.get("user_activity_category") == "wordwheel-query"],
               each={"activity_value": "secret", "timestamp": at("23T14:40:17")})
    pages = run.index["windows-search-indexed-page"]
    for stamp, url in lines(INDEXED_PAGES, 2):
        yield item(44, "Pages in Windows.edb", f"{stamp} {url}", [row for row in pages if address(row["url"]) == address(url)],
                   one={"visited_at": at(stamp)})


def grade_mail(run: Run) -> Iterator[Item]:
    mails = list(run.rows("email", "email-container-inventory", "email-message"))
    name = "iaman.informant@nist.gov.ost"
    yield item(19, "Mail account", "OST path",
               [{"path": in_image(row["_path"])} for row in mails if row["_type"] == "email-container-inventory" and leaf(row["_path"]) == name],
               each={"path": HOME + rf"AppData\Local\Microsoft\Office\{name}"})
    yield item(20, "Mail account", "address", run.index["email-message"], each={"account": PEOPLE["iaman"]})
    store = [row for row in mails if row["_type"] == "email-message" and name in str(row["_path"]).casefold()]
    yield from mail_items(21, "Mail messages in the OST", mail_rows(store), lambda mail: mail.ost)
    yield from mail_items(45, "Mail messages in Windows.edb", mail_rows(run.index["email-message"]), lambda mail: mail.index)


def grade_files(run: Run) -> Iterator[Item]:
    # WHY: a USN is the offset of one journal record. Old and new name are two records with their own reason.
    records = defaultdict(list)
    names = defaultdict(list)
    for row in run.filesystem["usn-record"]:
        records[int(row["usn"])].append(row)
        names[leaf(row["file_name"])].append(row)
    for line in RENAMES.strip().splitlines():
        stamp, folder, *pair = line.split("|")
        for usn, name, reason in ((pair[0], pair[1], "RENAME_OLD_NAME"), (pair[2], pair[3], "RENAME_NEW_NAME")):
            path = text("\\".join(filter(None, (DESKTOP + "S data", folder, name))))[2:]
            yield item(23, "Renamed files ($UsnJrnl)", f"{usn} {name}", records[int(usn)], each={
                "file_name": name, "timestamp": at(stamp), "reason": reason,
                "file_path": Like(path, lambda value, path=path: bool(value) and path.endswith("\\" + text(value).removeprefix("c:").lstrip("\\")))})

    # WHY: BagMRU evidence has a folder once for each hive and view. The row time is the last write of the folder's own key;
    # six answers print the time of the parent key, which the row of that folder does not hold.
    bags = [{**row, "path": str(row.get("shell_path")).removeprefix("My Computer\\")}
            for row in run.rows("windows-shellbags", "shellbag-entry") if informant(row)]
    for stamp, path in lines(FOLDERS, 2):
        yield item(26 if path.endswith(".zip") else 25 if path[0] == "E" else 27, "Folders opened (ShellBags)", f"{stamp} {path}",
                   [row for row in bags if text(row["path"]) == text(path)], one={"timestamp": at(stamp)})

    # WHY: V: is the mapped share (answer 27); a link to it holds the drive and the share, and both are the same evidence.
    opened = defaultdict(list)
    for row in run.rows("recent-files", "recent-shortcut", "jumplist-entry"):
        if row.get("user") != "informant":
            continue
        if row["_type"] == "jumplist-entry":
            opened["JumpList"].append({"paths": [row.get("destlist_path")], "timestamp": row.get("destlist_last_modified_at")})
        else:
            mapped = f"{row['device_name']}\\{row.get('common_path_suffix')}" if row.get("device_name") else None
            opened["Office-LNK" if row.get("location") == "office-recent" else "Windows-LNK"].append(
                {"paths": [row.get("target_path"), mapped], "timestamp": row.get("source_file_mtime")})
    opened["Office-registry"] = [{"paths": [row.get("file_path")], "timestamp": row.get("last_opened_at")}
                                 for row in run.registry["registry-office-mru"] if row.get("mru_kind") == "file"]
    for question, source, stamp, path in lines(OPENED, 4):
        yield item(int(question), "Files opened (LNK, jump lists, Office)", f"{source} {stamp} {path}",
                   [row for row in opened[source] if leaf(path) in map(leaf, row["paths"])], one={
            "paths": Like(path, lambda value, path=path: text(path) in map(text, value)), "timestamp": at(stamp)})

    staged = [{"path": value} for row in run.filesystem["usn-record"] + run.filesystem["mft-record"] if (value := row.get("file_path"))]
    staged += [{"path": row["original_path"]} for row in run.filesystem["recycle-bin-entry"]] + run.listing
    held = defaultdict(list)
    for row in staged:
        if "\\burn\\burn\\" in row["path"].casefold():
            held[leaf(row["path"])].append({"path": text(row["path"]).removeprefix("c:")})
    for name in BURNED:
        yield item(34, "Files staged for the CD", name, held[leaf(name)], one={"path": text(BURN + name)[2:]})

    created, changed = at("24T14:48:40"), at("24T14:59:30")
    letter = {"path": RESIGNATION + ".docx"}
    yield item(36, "Resignation letter", "$STANDARD_INFORMATION times", run.located, each={
        **letter, "fs_created_at": created, "fs_modified_at": changed, "fs_accessed_at": changed, "fs_changed_at": changed})
    entries = [entry.get("timestamps") or {} for row in run.filesystem["mft-record"] if leaf(row.get("file_path")) == leaf(letter["path"])
               for entry in row.get("file_name_entries") or ()]
    yield item(36, "Resignation letter", "$FILE_NAME times", entries, each={
        "created_at": created, "modified_at": changed, "accessed_at": changed, "mft_modified_at": changed})
    yield item(36, "Resignation letter", "times in docProps/core.xml",
               [row for row in run.rows("generic-documents", "document-metadata-risk") if text(in_image(row["_path"])) == text(letter["path"])],
               each={"created_at": at("24T14:32:00"), "modified_at": at("24T14:59:00")})
    yield item(37, "Resignation letter", "printed XPS file", run.located, each={"path": RESIGNATION + ".xps", "fs_modified_at": at("25T11:28:34")})
    for name in ("thumbcache_32.db", "thumbcache_64.db", "thumbcache_256.db", "thumbcache_idx.db"):
        yield item(38, "Thumbnail cache files", name, run.located, one={"path": HOME + rf"AppData\Local\Microsoft\Windows\Explorer\{name}"})
    notes = HOME + r"AppData\Roaming\Microsoft\Sticky Notes\StickyNotes.snt"
    yield item(40, "Sticky Notes", "file and its time", run.located, each={"path": notes, "fs_modified_at": at("24T14:31:59")})
    yield item(41, "Sticky Notes", "text", run.rows("generic-documents", "sticky-note"),
               each={"text_preview": "Tomorrow\u2026 Everything will be OK\u2026"})

    # WHY: Windows.edb evidence holds one item for a path, so each row must agree.
    indexed = run.index["windows-search-indexed-file"] + run.index["windows-search-missing-file"]
    menu = text(r"C:\ProgramData\Microsoft\Windows\Start Menu") + "\\"
    yield item(43, "Kinds of data in Windows.edb", "Start Menu", [row for row in indexed if text(row["item_path"]).startswith(menu)])
    yield item(43, "Kinds of data in Windows.edb", "Sticky Note", run.index["windows-search-indexed-note"])
    for stamp, path in lines(INDEXED_FILES, 2):
        yield item(46, "Desktop files in Windows.edb", path, [row for row in indexed if text(row["item_path"]) == text(DESKTOP + path)],
                   each={"created_at": at(stamp)})

    # WHY: a $I file of the Recycle Bin is evidence of one deleted object, so each row must agree.
    for name, stamp, path in lines(RECYCLED, 3):
        yield item(51, "Recycle Bin", f"{name} {path}", [row for row in run.filesystem["recycle-bin-entry"] if f"$I{row['recycle_id']}" == name],
                   each={"original_path": BURN + path, "deleted_at": at(stamp)})
    period = Like("25T11:13:39 to 11:14:44", lambda value: near(value, at("25T11:14:11.5"), 34.5))
    for name in WIPED:
        yield item(52, "Wiped and deleted files ($UsnJrnl)", f"wiped {name}", names[name.casefold()], one={"timestamp": period})
    for name in ("ccsetup504.exe", "Eraser 6.2.0.2962.exe"):
        yield item(52, "Wiped and deleted files ($UsnJrnl)", f"deleted {name}", names[name.casefold()], one={"timestamp": at("25T11:15:45")})


def grade_cloud(run: Run) -> Iterator[Item]:
    for path, more in CLOUD_PATHS:
        yield item(29, "Cloud service traces", path, run.located, one={"path": path, **more})
    for name in ("Software\\Google\\Drive", "Classes\\GoogleDrive.*"):
        yield item(29, "Cloud service traces", f"HKU\\informant\\{name}", [
            row for row in run.registry["registry-key-tree-node"]
            if row["key_path"].endswith(name) or (name.endswith("*") and "_Classes\\GoogleDrive." in row["key_path"])])
    # WHY: the log has a line for each step of a file; one line with the published timestamp and values is the evidence.
    events = list(run.rows("cloud-sync", "cloud-sync-event"))

    def step(operation: str, name: str = "") -> list[Row]:
        return [row for row in events if row.get("operation") == operation and (not name or row.get("file_name") == name)]

    account = "iaman.informant.personal@gmail.com"
    yield item(31, "Google Drive log", "account and its logon", step("sign-in"), one={"actor": account, "timestamp": at("23T16:05:32")})
    for name, printed, size, mtime in CLOUD_FILES:
        yield item(30, "Google Drive log", f"created {name}", step("local-create", name), one={
            "timestamp": at("23T16:32:35"), "size": size, "file_modified_at": datetime.fromtimestamp(mtime, timezone.utc)})
        yield item(30, "Google Drive log", f"deleted {name}", step("delete", name), one={
            "timestamp": at("23T16:42:17"), "file_modified_at": at(printed, 5)})
    yield item(52, "Google Drive log", "signing out", step("sign-out"), one={"timestamp": at("25T11:22:47")})
    for name in ("sync_config.db", "snapshot.db"):
        yield item(52, "Google Drive log", f"deleting {name}", step("delete", name), one={"timestamp": at("25T11:22:48")})


def report(items: list[Item]) -> str:
    totals: dict[str, Counter] = defaultdict(Counter)
    questions = defaultdict(set)
    for entry in items:
        totals[entry.group].update([entry.result, *(["disputed"] if entry.disputed else [])])
        questions[entry.group].add(entry.question)
    everything = sum(totals.values(), Counter())

    def cells(counts: Counter) -> str:
        total = counts["found"] + counts["missing"] + counts["wrong"]
        return f"{total} | {counts['found']} | {counts['missing']} | {counts['wrong']} | {counts['disputed']} |"

    left = sum(count for _, count, _ in NOT_COMPARED)
    out = ["| Published answer | Question | Items | Found | Missing | Wrong | Disputed |", "| --- | --- | ---: | ---: | ---: | ---: | ---: |"]
    out += [f"| {group} | {', '.join(map(str, sorted(questions[group])))} | {cells(counts)}" for group, counts in totals.items()]
    out += [f"| **Total** | | {cells(everything)}",
            f"| not compared: {left} published values (questions {', '.join(str(number) for number, _, _ in NOT_COMPARED)}) | | | | | | |"]
    out += ["", "| Not compared: question | Values | Reason |", "| --- | ---: | --- |"]
    out += [f"| {number} | {count} | {reason} |" for number, count, reason in NOT_COMPARED]
    out += ["", "| Disputed | Published | Evidence | Reason |", "| --- | --- | --- | --- |"]
    out += [f"| {entry.group}: {entry.item} | {dispute.published} | {dispute.evidence} | {dispute.reason} |"
            for entry in items if entry.disputed and (dispute := DISPUTED[entry.group, entry.item])]
    out += ["", "| Not found, not disputed | Result | Difference |", "| --- | --- | --- |"]
    out += [f"| {entry.group}: {entry.item} | {entry.result} | {'; '.join(entry.differs)} |"
            for entry in items if entry.result != "found" and not entry.disputed]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--run", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path, help="JSON with every graded item")
    args = parser.parse_args(argv)
    items = list(grade(Run(args.run)))
    groups: dict[str, Counter] = defaultdict(Counter)
    for entry in items:
        groups[entry.group][entry.result] += 1
    args.output.write_text(json.dumps({
        "schema_version": "public-nist-leakage-answers-v2",
        "source": "https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf",
        "groups": groups, "items": [entry._asdict() for entry in items],
        "disputed": [{"group": entry.group, "item": entry.item, "result": entry.result, "published": dispute.published,
                      "evidence": dispute.evidence, "reason": dispute.reason}
                     for entry in items if entry.disputed and (dispute := DISPUTED[entry.group, entry.item])],
        "not_compared": [{"question": number, "values": count, "reason": reason} for number, count, reason in NOT_COMPARED],
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(report(items))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
