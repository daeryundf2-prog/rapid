"""Mail and news accounts of Outlook Express; passwords are never copied."""

from __future__ import annotations

from collections.abc import Iterable

from .rows import DepthRow, last_written_row
from .sources import KeySource, KeyView
from .values import as_int, text

ACCOUNT_MANAGER = r"Software\Microsoft\Internet Account Manager\Accounts"
# WHY: format: the values of an account start with the name of their protocol ("POP3 Server", "SMTP Email Address").
INCOMING = ("POP3", "IMAP", "HTTPMail", "NNTP")
OUTGOING = "SMTP"


def outlook_express_account_rows(source: KeySource) -> Iterable[DepthRow]:
    """A row per account with a mail or news server. The first identity has its accounts in the main key, further ones below
    ``Identities``. Directory services (LDAP) are left out: Windows creates four itself."""
    identities = source.key("Identities")
    places = [("", ACCOUNT_MANAGER)]
    for identity in source.subkeys(identities) if identities is not None else []:
        places.append((text(identity.values.get("Username")) or identity.name, f"{identity.rel}\\{ACCOUNT_MANAGER}"))
    for identity_name, place in places:
        accounts = source.key(place)
        for account in source.subkeys(accounts) if accounts is not None else []:
            row = _account_row(source, account, identity_name)
            if row is not None:
                yield row


def _account_row(source: KeySource, account: KeyView, identity_name: str) -> DepthRow | None:
    values = account.values

    def field(protocol: str, name: str) -> str:
        return text(values.get(f"{protocol} {name}")).strip()

    protocols = [protocol for protocol in (*INCOMING, OUTGOING) if field(protocol, "Server")]
    if not protocols:
        return None
    kind = protocols[0]
    # WHY: format: the address of a mail account is only kept with its SMTP server.
    addresses = [address for protocol in ("SMTP", "NNTP") if (address := field(protocol, "Email Address"))]
    names = [name for protocol in ("SMTP", "NNTP") if (name := field(protocol, "Display Name"))]
    saved = [protocol for protocol in protocols if values.get(f"{protocol} Password2") or values.get(f"{protocol} Password")]
    server, user_name = field(kind, "Server"), field(kind, "User Name")
    label = addresses[0] if addresses else user_name or server
    return last_written_row(
        "email-client-account",
        "Outlook Express 계정",
        account,
        {
            "user": source.user,
            "mail_client": "Outlook Express",
            "mail_client_id": "outlook-express",
            "mail_client_label_ko": "Outlook Express",
            "identity_name": identity_name,
            "account": label,
            "account_key": account.name,
            "account_name": text(values.get("Account Name")),
            "display_name": names[0] if names else "",
            "identity_emails": sorted(set(addresses)),
            "server_type": kind.lower(),
            "server_hostname": server,
            "server_username": user_name,
            "server_port": as_int(values.get(f"{kind} Port")),
            "smtp_server": field(OUTGOING, "Server"),
            "password_saved": bool(saved),
            "secret_values_stored": False,
            "evidence_note": "계정 설정입니다. 시각은 계정 키의 마지막 기록이며 메일을 주고받은 시각이 아닙니다. "
            "저장된 암호는 보호된 저장소(Protected Storage)에 있고 읽지 않습니다.",
        },
        preview=f"{kind} {server} {label}".strip(),
    )
