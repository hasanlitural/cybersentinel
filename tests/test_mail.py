import pytest

from sentinel import ingest, service
from sentinel.store import Store

PREFIX = "2026-01-01T09:00:00Z training dovecot: "
MESSAGE = "imap-login: Disconnected (auth failed, 2 attempts): user=<example>, method=PLAIN, rip=2001:db8::4, lip=::1"


def test_dovecot_failure_is_one_connection():
    event = ingest.parse_line(PREFIX + MESSAGE)
    assert (event["category"], event["outcome"], event["user"], event["ip"]) == (
        "auth",
        "failure",
        "example",
        "2001:db8::4",
    )
    assert ingest.parse_line(PREFIX + MESSAGE + ", rip=192.0.2.5")["error"]
    for altered in (
        MESSAGE.replace("auth failed", "no auth attempts"),
        "forwarded " + MESSAGE,
    ):
        assert not ingest.parse_line(PREFIX + altered)["outcome"]
    assert not ingest.parse_line(PREFIX.replace("dovecot", "other") + MESSAGE)[
        "outcome"
    ]


@pytest.mark.parametrize("backend", ["pam", "sql", "ldap", "passwd-file"])
def test_dovecot_auth_linked_to_real_evidence(tmp_path, backend):
    path = tmp_path / "mail.log"
    path.write_text(
        "".join(
            PREFIX + f"auth: {backend}(training,192.0.2.30): Password mismatch\n"
            for _ in range(5)
        )
    )
    store = Store(tmp_path)
    sid = service.analyze(store, [path], "mail", contamination=0)
    hits = store.report(sid, ["detections"])["detections"]
    assert [h["evidence"] for h in hits if h["rule"] == "AUTH-001"] == [[1, 2, 3, 4, 5]]
