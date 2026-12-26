"""Tests for plato-room-acl — role permissions, wildcards, expiry and audit."""
import time

import pytest

from plato_room_acl import ACLEntry, Permission, Role, RoomACL


@pytest.fixture
def acl():
    return RoomACL()


def test_grant_member_can_read(acl):
    acl.grant("room1", "agent1", Role.MEMBER)
    assert acl.check("room1", "agent1", Permission.READ) is True
    assert acl.check("room1", "agent1", Permission.WRITE) is True


def test_viewer_cannot_write(acl):
    acl.grant("room1", "agent1", Role.VIEWER)
    assert acl.check("room1", "agent1", Permission.READ) is True
    assert acl.check("room1", "agent1", Permission.WRITE) is False


def test_moderator_has_kick_and_invite(acl):
    acl.grant("room1", "agent1", Role.MODERATOR)
    assert acl.check("room1", "agent1", Permission.KICK) is True
    assert acl.check("room1", "agent1", Permission.INVITE) is True
    assert acl.check("room1", "agent1", Permission.ADMIN) is False


def test_owner_has_every_permission(acl):
    acl.grant("room1", "agent1", Role.OWNER)
    for permission in Permission:
        assert acl.check("room1", "agent1", permission) is True


def test_banned_agent_is_denied(acl):
    acl.grant("room1", "agent1", Role.BANNED)
    assert acl.check("room1", "agent1", Permission.READ) is False


def test_expired_entry_is_denied(acl):
    acl.grant("room1", "agent1", Role.MEMBER, expires_at=time.time() - 1)
    assert acl.check("room1", "agent1", Permission.READ) is False


def test_extra_permissions_are_honoured(acl):
    acl.grant("room1", "agent1", Role.VIEWER, permissions=[Permission.KICK])
    assert acl.check("room1", "agent1", Permission.KICK) is True


def test_unknown_agent_is_denied(acl):
    assert acl.check("room1", "nobody", Permission.READ) is False


def test_wildcard_grants_read(acl):
    acl.grant_wildcard("room1", "*", Role.GUEST)
    assert acl.check("room1", "anyone", Permission.READ) is True
    assert acl.check("room1", "anyone", Permission.WRITE) is False


def test_prefix_wildcard_matches(acl):
    acl.grant_wildcard("room1", "team-*", Role.MEMBER)
    assert acl.check("room1", "team-alpha", Permission.READ) is True
    assert acl.check("room1", "other", Permission.READ) is False


def test_revoke_removes_entry(acl):
    acl.grant("room1", "agent1", Role.MEMBER)
    assert acl.revoke("room1", "agent1") is True
    assert acl.revoke("room1", "agent1") is False
    assert acl.check("room1", "agent1", Permission.READ) is False


def test_get_role(acl):
    acl.grant("room1", "agent1", Role.MODERATOR)
    assert acl.get_role("room1", "agent1") is Role.MODERATOR
    assert acl.get_role("room1", "unknown") is None


def test_members_filters_by_role(acl):
    acl.grant("room1", "a1", Role.MEMBER)
    acl.grant("room1", "a2", Role.VIEWER)
    assert len(acl.members("room1")) == 2
    assert [e.agent_id for e in acl.members("room1", Role.MEMBER)] == ["a1"]


def test_grant_returns_entry(acl):
    entry = acl.grant("room1", "agent1", Role.MEMBER, granted_by="admin")
    assert isinstance(entry, ACLEntry)
    assert entry.granted_by == "admin"


def test_purge_expired_removes_stale_entries(acl):
    acl.grant("room1", "old", Role.MEMBER, expires_at=time.time() - 1)
    acl.grant("room1", "live", Role.MEMBER)
    assert acl.purge_expired() == 1
    assert acl.get_role("room1", "old") is None
    assert acl.get_role("room1", "live") is Role.MEMBER


def test_audit_log_records_checks(acl):
    acl.grant("room1", "agent1", Role.MEMBER)
    acl.check("room1", "agent1", Permission.READ)
    log = acl.audit_log()
    assert log
    assert log[-1].action == "check"
    assert log[-1].allowed is True


def test_audit_can_be_disabled():
    quiet = RoomACL(audit=False)
    quiet.grant("room1", "agent1", Role.MEMBER)
    quiet.check("room1", "agent1", Permission.READ)
    assert quiet.audit_log() == []


def test_stats(acl):
    acl.grant("room1", "agent1", Role.MEMBER)
    acl.grant("room1", "agent2", Role.VIEWER)
    acl.grant_wildcard("room1", "*", Role.GUEST)
    stats = acl.stats
    assert stats["rooms"] == 1
    assert stats["entries"] == 2
    assert stats["wildcards"] == 1
