"""Stable ids and one serving account per station."""

from __future__ import annotations

import logging

import pytest

from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.identity import StationClaims, entity_unique_id
from eufy_home_security.testing import SYNTHETIC

OTHER_STATION_SN = "T8030P2000054321"
OWNER = "owner@example.com"
MEMBER = "member@example.com"
GUEST = "guest@example.com"
OTHER = "other@example.com"


def _station(serial: str = SYNTHETIC.station_sn, *, member_type: int | None = None) -> CloudDevice:
    member = (
        {} if member_type is None else {"admin_user_id": "owner-id", "member_type": member_type}
    )
    return CloudDevice(
        device_sn=serial,
        device_type=18,
        name="HomeBase",
        p2p_did=SYNTHETIC.did,
        member_type=member_type,
        raw={"member": member} if member else {},
    )


class Changes(list[str]):
    def __call__(self, account: str) -> None:
        self.append(account)


def test_entity_unique_id_is_the_serial_and_the_key() -> None:
    assert (
        entity_unique_id(SYNTHETIC.station_sn, "guard_mode") == f"{SYNTHETIC.station_sn}_guard_mode"
    )


@pytest.mark.parametrize(
    ("serial", "key"),
    [
        ("", "battery"),
        ("T8030_P2", "battery"),
        (SYNTHETIC.station_sn, ""),
        (SYNTHETIC.station_sn, "Guard"),
    ],
)
def test_entity_unique_id_rejects_ambiguous_parts(serial: str, key: str) -> None:
    # A serial with "_" could collide: ("A_b", "c") and ("A", "b_c") would both be "A_b_c".
    with pytest.raises(ValueError, match=r"serial|key"):
        entity_unique_id(serial, key)


def test_a_free_station_goes_to_the_first_account_and_stays_with_it() -> None:
    claims = StationClaims()
    assert claims.claim(MEMBER, [_station(member_type=1)]) == {SYNTHETIC.station_sn}
    assert claims.claim(MEMBER, [_station(member_type=1)]) == {
        SYNTHETIC.station_sn
    }  # a rediscovery
    assert claims.holder(SYNTHETIC.station_sn) == MEMBER
    assert claims.holder(OTHER_STATION_SN) is None


def test_the_owner_takes_a_station_from_a_shared_account() -> None:
    changes = Changes()
    claims = StationClaims(changes)
    claims.claim(MEMBER, [_station(member_type=1), _station(OTHER_STATION_SN, member_type=1)])

    assert claims.claim(OWNER, [_station()]) == {SYNTHETIC.station_sn}
    assert changes == [MEMBER]  # told once to rebuild, however many stations moved
    assert claims.holder(SYNTHETIC.station_sn) == OWNER
    assert claims.holder(OTHER_STATION_SN) == MEMBER  # the owner does not see this one

    # The shared account rebuilds: it keeps only the station the owner does not serve.
    claims.release(MEMBER)
    assert changes == [MEMBER]  # releasing its own claims wakes nobody
    assert claims.claim(
        MEMBER, [_station(member_type=1), _station(OTHER_STATION_SN, member_type=1)]
    ) == {OTHER_STATION_SN}

    # When the owner's account goes, the waiting shared account is told to rebuild.
    claims.release(OWNER)
    assert changes == [MEMBER, MEMBER]
    assert claims.holder(SYNTHETIC.station_sn) is None


def test_owner_member_type_counts_as_owner() -> None:
    changes = Changes()
    claims = StationClaims(changes)
    claims.claim(GUEST, [_station(member_type=0)])
    assert claims.claim(OWNER, [_station(member_type=2)]) == {SYNTHETIC.station_sn}
    assert changes == [GUEST]


def test_between_shared_accounts_the_first_keeps_it() -> None:
    changes = Changes()
    claims = StationClaims(changes)
    claims.claim(MEMBER, [_station(member_type=1)])
    assert claims.claim(GUEST, [_station(member_type=0)]) == frozenset()
    assert changes == []

    claims.release(MEMBER)
    assert changes == [GUEST]
    assert claims.claim(GUEST, [_station(member_type=0)]) == {SYNTHETIC.station_sn}


def test_an_account_that_left_is_not_woken() -> None:
    changes = Changes()
    claims = StationClaims(changes)
    claims.claim(MEMBER, [_station(member_type=1)])
    claims.claim(GUEST, [_station(member_type=0)])
    claims.release(GUEST)  # stopped while waiting
    claims.release(MEMBER)
    assert changes == []


def test_a_failing_callback_is_logged_not_raised(caplog: pytest.LogCaptureFixture) -> None:
    def boom(_account: str) -> None:
        raise RuntimeError("boom")

    claims = StationClaims(boom)
    claims.claim(MEMBER, [_station(member_type=1)])
    with caplog.at_level(logging.ERROR):
        assert claims.claim(OWNER, [_station()]) == {SYNTHETIC.station_sn}
    assert "callback raised" in caplog.text


LOCK_SN = "T85L0P2000000001"
OTHER_LOCK_SN = "T85L0P2000000002"


def _lock(serial: str = LOCK_SN, *, member_type: int | None = None) -> CloudDevice:
    """A Wi-Fi lock without a station; shared to the account when ``member_type`` is set."""
    member = (
        {} if member_type is None else {"admin_user_id": "owner-id", "member_type": member_type}
    )
    return CloudDevice(
        device_sn=serial,
        device_type=201,
        name="Door",
        station_sn=serial,
        member_type=member_type,
        raw={"member": member} if member else {},
    )


def test_a_lock_goes_to_its_owners_account_whichever_claims_first() -> None:
    changes = Changes()
    claims = StationClaims(changes)
    assert claims.claim(MEMBER, [], [_lock(member_type=1)]) == {LOCK_SN}
    assert claims.claim(OWNER, [], [_lock()]) == {LOCK_SN}
    assert changes == [MEMBER]  # the shared account must rebuild
    assert claims.holder(LOCK_SN) == OWNER
    assert claims.claim(MEMBER, [], [_lock(member_type=1)]) == frozenset()  # it waits

    other = StationClaims(changes := Changes())
    assert other.claim(OWNER, [], [_lock()]) == {LOCK_SN}
    assert other.claim(MEMBER, [], [_lock(member_type=1)]) == frozenset()
    assert other.holder(LOCK_SN) == OWNER
    assert changes == []


@pytest.mark.parametrize("member_type", [1, None], ids=["both-shared", "both-owner"])
def test_between_equal_accounts_the_first_to_claim_a_lock_keeps_it(
    member_type: int | None,
) -> None:
    changes = Changes()
    claims = StationClaims(changes)
    assert claims.claim(MEMBER, [], [_lock(member_type=member_type)]) == {LOCK_SN}
    assert claims.claim(GUEST, [], [_lock(member_type=member_type)]) == frozenset()
    assert claims.holder(LOCK_SN) == MEMBER
    assert changes == []


def test_a_lock_the_holder_closes_on_or_no_longer_lists_goes_to_the_waiting_account() -> None:
    changes = Changes()
    claims = StationClaims(changes)
    claims.claim(MEMBER, [], [_lock(member_type=1), _lock(OTHER_LOCK_SN, member_type=1)])
    assert claims.claim(GUEST, [], [_lock(member_type=0)]) == frozenset()

    # The holder's list drops one lock: that one is given up, the waiting account told.
    assert claims.claim(MEMBER, [], [_lock(OTHER_LOCK_SN, member_type=1)]) == {OTHER_LOCK_SN}
    assert changes == [GUEST]
    assert claims.holder(LOCK_SN) is None
    assert claims.holder(OTHER_LOCK_SN) == MEMBER
    assert claims.claim(GUEST, [], [_lock(member_type=0)]) == {LOCK_SN}

    # A waiting account that stops listing a lock is not told when it is freed.
    claims.claim(GUEST, [], [_lock(member_type=0), _lock(OTHER_LOCK_SN, member_type=0)])
    claims.claim(GUEST, [], [_lock(member_type=0)])
    claims.release(MEMBER)
    assert changes == [GUEST]
    assert claims.holder(OTHER_LOCK_SN) is None

    # Closing gives up every lock the account holds; the account waiting for it is told.
    claims.claim(MEMBER, [], [_lock(member_type=1)])
    claims.release(GUEST)
    assert changes == [GUEST, MEMBER]
    assert claims.holder(LOCK_SN) is None
    assert claims.claim(GUEST, [], [_lock(member_type=0)]) == {LOCK_SN}


def test_a_lock_claim_leaves_the_accounts_station_claims_alone() -> None:
    claims = StationClaims()
    claims.claim(MEMBER, [_station(member_type=1)])
    claims.claim(MEMBER, [], [_lock(member_type=1)])
    claims.claim(MEMBER, [], [])
    assert claims.holder(SYNTHETIC.station_sn) == MEMBER
    assert claims.holder(LOCK_SN) is None


def _paired_lock(member_type: int | None = None) -> CloudDevice:
    """:func:`_lock` paired to the synthetic station."""
    lock = _lock(member_type=member_type)
    return CloudDevice(
        device_sn=lock.device_sn,
        device_type=lock.device_type,
        name=lock.name,
        station_sn=SYNTHETIC.station_sn,
        member_type=member_type,
        raw=lock.raw,
    )


STATION_SN = SYNTHETIC.station_sn


@pytest.mark.parametrize("station_first", [True, False], ids=["station-first", "lock-first"])
def test_a_lock_goes_with_its_station_to_the_account_that_lists_both(
    station_first: bool,
) -> None:
    """Whichever is claimed first, the account holding the station serves the lock it lists
    paired to it, even against the lock's owner account; the lock's account waits for the
    lock and takes it when the station's account is released."""
    changes = Changes()
    claims = StationClaims(changes)
    station, lock = _station(member_type=1), _paired_lock(member_type=1)
    if station_first:
        assert claims.claim(MEMBER, [station], [lock]) == {STATION_SN, LOCK_SN}
        assert claims.claim(OWNER, [], [_paired_lock()]) == frozenset()
        assert changes == []
    else:
        assert claims.claim(OWNER, [], [_paired_lock()]) == {LOCK_SN}
        assert claims.claim(MEMBER, [station], [lock]) == {STATION_SN, LOCK_SN}
        assert changes == [OWNER]  # it lost the lock: rebuild
        assert claims.claim(OWNER, [], [_paired_lock()]) == frozenset()
    assert claims.holder(LOCK_SN) == MEMBER
    assert claims.claim(MEMBER, [station], [lock]) == {STATION_SN, LOCK_SN}
    assert changes == ([] if station_first else [OWNER])

    claims.release(MEMBER)
    assert changes[-1] == OWNER
    assert claims.claim(OWNER, [], [_paired_lock()]) == {LOCK_SN}


@pytest.mark.parametrize("station_first", [True, False], ids=["station-first", "lock-first"])
def test_a_lock_the_stations_account_does_not_list_is_claimed_by_itself(
    station_first: bool,
) -> None:
    changes = Changes()
    claims = StationClaims(changes)
    if station_first:
        claims.claim(MEMBER, [_station(member_type=1)])
    assert claims.claim(GUEST, [], [_paired_lock(member_type=1)]) == {LOCK_SN}
    if not station_first:
        assert claims.claim(MEMBER, [_station(member_type=1)]) == {STATION_SN}
    assert (claims.holder(STATION_SN), claims.holder(LOCK_SN)) == (MEMBER, GUEST)
    assert changes == []


def test_a_lock_follows_the_stations_accounts_list_in_and_out() -> None:
    """The station's account starts listing the lock: it takes it from its owner's account,
    which waits; it stops listing it: the owner's account is told and takes it back."""
    changes = Changes()
    claims = StationClaims(changes)
    station, lock = _station(member_type=1), _paired_lock(member_type=1)
    claims.claim(MEMBER, [station])
    claims.claim(OWNER, [], [_paired_lock()])
    assert claims.claim(MEMBER, [station], [lock]) == {STATION_SN, LOCK_SN}
    assert changes == [OWNER]
    assert claims.claim(OWNER, [], [_paired_lock()]) == frozenset()
    assert claims.claim(MEMBER, [station]) == {STATION_SN}
    assert changes == [OWNER, OWNER]
    assert claims.holder(LOCK_SN) is None
    assert claims.claim(OWNER, [], [_paired_lock()]) == {LOCK_SN}


def test_a_station_takes_over_a_paired_lock_and_keeps_its_waiting_accounts() -> None:
    """The lock's holder and the accounts waiting for it all wait for the lock then; only
    the holder rebuilds at once, every one of them when the station is released."""
    changes = Changes()
    claims = StationClaims(changes)
    claims.claim(OWNER, [], [_paired_lock()])
    assert claims.claim(GUEST, [], [_paired_lock(member_type=1)]) == frozenset()
    claims.claim(MEMBER, [_station(member_type=1)], [_paired_lock(member_type=1)])
    assert changes == [OWNER]
    claims.release(MEMBER)
    assert changes == [OWNER, GUEST, OWNER]


@pytest.mark.parametrize("lists_lock", [True, False], ids=["lists-lock", "station-only"])
def test_a_lock_held_with_its_station_moves_or_is_freed_with_the_station(
    lists_lock: bool,
) -> None:
    """The station's owner account takes the station: the lock held with it moves along
    when that account lists it too (its waiting account keeps waiting), else is freed (the
    waiting account is told)."""
    changes = Changes()
    claims = StationClaims(changes)
    claims.claim(MEMBER, [_station(member_type=1)], [_paired_lock(member_type=1)])
    claims.claim(GUEST, [], [_paired_lock(member_type=1)])
    locks = [_paired_lock()] if lists_lock else []
    claims.claim(OWNER, [_station()], locks)
    assert claims.holder(STATION_SN) == OWNER
    if lists_lock:
        assert claims.holder(LOCK_SN) == OWNER
        assert changes == [MEMBER]
    else:
        assert claims.holder(LOCK_SN) is None
        assert changes == [MEMBER, GUEST]
    # The station's former account lists both still: it waits for the station, and for the
    # lock while the station's account holds it, else it claims the lock by itself.
    assert claims.claim(MEMBER, [_station(member_type=1)], [_paired_lock(member_type=1)]) == (
        frozenset() if lists_lock else {LOCK_SN}
    )
    assert claims.claim(GUEST, [], [_paired_lock(member_type=1)]) == frozenset()


def test_a_lock_held_with_its_station_is_not_taken_by_another_station() -> None:
    claims = StationClaims(changes := Changes())
    claims.claim(MEMBER, [_station(member_type=1)], [_paired_lock(member_type=1)])
    repaired = CloudDevice(
        device_sn=LOCK_SN, device_type=201, name="Door", station_sn=OTHER_STATION_SN
    )
    assert claims.claim(OWNER, [_station(OTHER_STATION_SN)], [repaired]) == {OTHER_STATION_SN}
    assert claims.holder(LOCK_SN) == MEMBER
    assert changes == []


def test_a_lock_repaired_to_a_station_another_account_holds_goes_to_that_account() -> None:
    """A lock its account holds by itself (its station held by nobody) is paired to a
    station another account holds and lists it with: that account takes the lock, the
    first waits for it and takes it back when the station's account is released."""
    changes = Changes()
    claims = StationClaims(changes)
    assert claims.claim(OWNER, [], [_paired_lock()]) == {LOCK_SN}
    repaired = CloudDevice(
        device_sn=LOCK_SN, device_type=201, name="Door", station_sn=OTHER_STATION_SN
    )
    member_station = _station(OTHER_STATION_SN, member_type=1)
    assert claims.claim(MEMBER, [member_station], [repaired]) == {OTHER_STATION_SN, LOCK_SN}
    assert changes == [OWNER]
    assert claims.holder(LOCK_SN) == MEMBER
    assert claims.claim(OWNER, [], [repaired]) == frozenset()
    claims.release(MEMBER)
    assert changes == [OWNER, OWNER]
    assert claims.claim(OWNER, [], [repaired]) == {LOCK_SN}


@pytest.mark.parametrize("relisted", [True, False], ids=["relisted", "station-taken"])
def test_a_lock_whose_station_leaves_the_holders_list_stays_with_the_holder(
    relisted: bool,
) -> None:
    """The holder's list drops the station but keeps the lock: the account holds the lock by
    itself then, so the station's owner account taking the station leaves it alone; when its
    list names the station again, it holds the lock with it, against the lock's owner
    account. The account waiting for the lock is never told."""
    changes = Changes()
    claims = StationClaims(changes)
    station, lock = _station(member_type=1), _paired_lock(member_type=1)
    claims.claim(MEMBER, [station], [lock])
    claims.claim(GUEST, [], [_paired_lock(member_type=1)])
    assert claims.claim(MEMBER, [], [lock]) == {LOCK_SN}
    if relisted:
        assert claims.claim(MEMBER, [station], [lock]) == {STATION_SN, LOCK_SN}
        assert claims.claim(OWNER, [], [_paired_lock()]) == frozenset()
    else:
        assert claims.claim(OWNER, [_station()]) == {STATION_SN}
        assert changes == [MEMBER]  # it lost the station only
        changes.clear()
    assert claims.holder(LOCK_SN) == MEMBER
    assert changes == []


def test_an_account_waiting_for_a_station_claims_the_paired_lock_by_itself() -> None:
    """An account that lists a station another account holds claims the lock paired to it
    by itself: it keeps it while the station's account does not list the lock, loses it to
    the lock's owner account, and both lose it to the station's account once that lists it."""
    changes = Changes()
    claims = StationClaims(changes)
    station, lock = _station(member_type=1), _paired_lock(member_type=1)
    claims.claim(MEMBER, [station])
    assert claims.claim(GUEST, [station], [lock]) == {LOCK_SN}
    assert claims.claim(GUEST, [station], [lock]) == {LOCK_SN}
    assert claims.holder(STATION_SN) == MEMBER
    assert changes == []
    assert claims.claim(OWNER, [], [_paired_lock()]) == {LOCK_SN}  # the owner's account wins
    assert changes == [GUEST]
    assert claims.claim(GUEST, [station], [lock]) == frozenset()
    assert claims.claim(MEMBER, [station], [lock]) == {STATION_SN, LOCK_SN}
    assert changes == [GUEST, OWNER]
    assert claims.claim(GUEST, [station], [lock]) == frozenset()


def test_a_station_claimed_by_the_locks_own_account_leaves_no_wait_behind() -> None:
    changes = Changes()
    claims = StationClaims(changes)
    claims.claim(MEMBER, [], [_paired_lock(member_type=1)])
    assert claims.claim(MEMBER, [_station(member_type=1)], [_paired_lock(member_type=1)]) == {
        STATION_SN,
        LOCK_SN,
    }
    assert claims.holder(LOCK_SN) == MEMBER
    claims.release(MEMBER)
    assert changes == []


LOCK_STATION_SN = "T8532P2000000003"


def _lock_station(member_type: int | None = None) -> CloudDevice:
    """A lock that is its own station: claimed as a station by an account that builds the
    station, by itself as a lock by one that skips it."""
    member = (
        {} if member_type is None else {"admin_user_id": "owner-id", "member_type": member_type}
    )
    return CloudDevice(
        device_sn=LOCK_STATION_SN,
        device_type=180,
        name="Door",
        station_sn=LOCK_STATION_SN,
        p2p_did=SYNTHETIC.did,
        member_type=member_type,
        raw={"member": member} if member else {},
    )


@pytest.mark.parametrize("station_first", [True, False], ids=["station-first", "lock-first"])
def test_a_station_claim_beats_a_lock_claim_of_the_same_serial(station_first: bool) -> None:
    """The account that builds a lock's own station holds its serial against an account that
    claims the lock by itself, whichever claims first and even when that one is the owner's;
    the lock's account waits, takes it when the station's account is released and loses it
    again when that account comes back."""
    changes = Changes()
    claims = StationClaims(changes)
    station, lock = _lock_station(member_type=1), _lock_station()
    if station_first:
        assert claims.claim(MEMBER, [station]) == {LOCK_STATION_SN}
        assert claims.claim(OWNER, [], [lock]) == frozenset()
        assert changes == []
    else:
        assert claims.claim(OWNER, [], [lock]) == {LOCK_STATION_SN}
        assert claims.claim(MEMBER, [station]) == {LOCK_STATION_SN}
        assert changes == [OWNER]  # it lost the lock: rebuild
        assert claims.claim(OWNER, [], [lock]) == frozenset()
    assert claims.holder(LOCK_STATION_SN) == MEMBER
    assert claims.claim(MEMBER, [station]) == {LOCK_STATION_SN}
    changes.clear()

    claims.release(MEMBER)
    assert changes == [OWNER]
    assert claims.claim(OWNER, [], [lock]) == {LOCK_STATION_SN}
    assert claims.claim(MEMBER, [station]) == {LOCK_STATION_SN}
    assert changes == [OWNER, OWNER]


def test_a_station_its_holder_claims_as_a_lock_goes_to_the_account_waiting_to_build_it() -> None:
    """The account holding a lock's station claims it by itself as a lock (its station is
    skipped now): the account waiting to build the station is told, takes the serial, and
    the former holder waits."""
    changes = Changes()
    claims = StationClaims(changes)
    station = _lock_station(member_type=1)
    claims.claim(MEMBER, [station])
    assert claims.claim(OTHER, [station]) == frozenset()
    assert claims.claim(MEMBER, [], [station]) == {LOCK_STATION_SN}
    assert claims.claim(MEMBER, [], [station]) == {LOCK_STATION_SN}
    assert changes == [OTHER]  # told once
    assert claims.claim(OTHER, [station]) == {LOCK_STATION_SN}
    assert changes == [OTHER, MEMBER]
    assert claims.claim(MEMBER, [], [station]) == frozenset()


@pytest.mark.parametrize("station_first", [True, False], ids=["station-first", "lock-first"])
def test_a_guests_station_claim_never_beats_a_lock_claim_that_may_lock(
    station_first: bool,
) -> None:
    """A guest of a lock that builds its station does not take the serial from an account
    that claims the lock by itself and may lock it, whichever claims first; it waits and
    builds the station once that account is released."""
    changes = Changes()
    claims = StationClaims(changes)
    station, lock = _lock_station(member_type=0), _lock_station()
    if station_first:
        assert claims.claim(GUEST, [station]) == {LOCK_STATION_SN}
        assert claims.claim(OWNER, [], [lock]) == {LOCK_STATION_SN}
        assert changes == [GUEST]
        assert claims.claim(GUEST, [station]) == frozenset()
    else:
        assert claims.claim(OWNER, [], [lock]) == {LOCK_STATION_SN}
        assert claims.claim(GUEST, [station]) == frozenset()
        assert changes == []
    assert claims.holder(LOCK_STATION_SN) == OWNER
    changes.clear()
    claims.release(OWNER)
    assert changes == [GUEST]
    assert claims.claim(GUEST, [station]) == {LOCK_STATION_SN}


def test_a_guests_station_claim_beats_a_guests_lock_claim() -> None:
    """Between two guests of the lock the station's claim still wins."""
    claims = StationClaims()
    assert claims.claim(MEMBER, [], [_lock_station(member_type=0)]) == {LOCK_STATION_SN}
    assert claims.claim(GUEST, [_lock_station(member_type=0)]) == {LOCK_STATION_SN}


def test_a_station_holders_guest_mark_follows_its_latest_list() -> None:
    """A holder listed as a guest of the lock and then as an admin keeps the station against
    a lock claim."""
    claims = StationClaims()
    assert claims.claim(OTHER, [_lock_station(member_type=0)]) == {LOCK_STATION_SN}
    assert claims.claim(OTHER, [_lock_station(member_type=1)]) == {LOCK_STATION_SN}
    assert claims.claim(OWNER, [], [_lock_station()]) == frozenset()


def test_a_lock_whose_station_nobody_holds_is_claimed_by_its_own_serial() -> None:
    claims = StationClaims()
    claims.claim(MEMBER, [_station(OTHER_STATION_SN, member_type=1)])
    assert claims.claim(
        MEMBER, [_station(OTHER_STATION_SN, member_type=1)], [_paired_lock(member_type=1)]
    ) == {OTHER_STATION_SN, LOCK_SN}
    assert claims.claim(OWNER, [], [_paired_lock()]) == {LOCK_SN}  # the owner's account wins
    assert claims.holder(LOCK_SN) == OWNER
    assert claims.holder(STATION_SN) is None
