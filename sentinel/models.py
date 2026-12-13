"""Offline, in-sample anomaly ranking and local address triage."""

from collections import Counter
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from math import cos, sin, tau

MIN_EVENTS = 20
MAX_EVENTS = 5000
_PRIVATE = tuple(
    ip_network(cidr)
    for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)


def _address(value: object) -> IPv4Address | IPv6Address | None:
    if not isinstance(value, str) or len(value) > 45 or "%" in value:
        return None
    try:
        address = ip_address(value)
    except ValueError:
        return None
    if isinstance(address, IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def _scope(address: IPv4Address | IPv6Address) -> str:
    if address.is_unspecified:
        return "Unspecified"
    if address.is_loopback:
        return "Loopback"
    if address.is_multicast:
        return "Multicast"
    if address.is_link_local:
        return "Link-local"
    if any(address in network for network in _PRIVATE):
        return "Private"
    if address.is_reserved:
        return "Reserved"
    return "Public" if address.is_global else "Special-use"


def risk(ip: str, events: int, failures: int, detections: int) -> dict:
    """Score observations only. Multiple detections can refer to the same event."""
    if any(type(n) is not int or n < 0 for n in (events, failures, detections)):
        raise ValueError("Activity counts must be nonnegative integers")
    if failures > events or (detections and not events):
        raise ValueError("Activity counts do not match event volume")
    address = _address(ip)
    if address is None:
        return {"scope": "Invalid", "score": None, "reason": "Invalid IP address"}
    failure_points = round(40 * failures / (events + 5))
    detection_points = min(60, 15 * detections)
    return {
        "scope": _scope(address),
        "score": failure_points + detection_points,
        "reason": (
            f"{failures}/{events} failures (+{failure_points}), "
            f"{detections} detections (+{detection_points})"
        ),
    }


def _hour(value: object) -> float | None:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is None:
            return None
        utc = stamp.astimezone(UTC)
    except (ValueError, OverflowError):
        return None
    return utc.hour + utc.minute / 60


def _features(events: list[dict]) -> list[dict]:
    addresses = [_address(event.get("ip")) for event in events]
    ips = Counter(ip for ip in addresses if ip is not None)
    users = Counter(
        user for event in events if isinstance(user := event.get("user"), str) and user
    )
    rows = []
    for event, ip in zip(events, addresses, strict=True):
        user = event.get("user")
        size = event.get("bytes")
        status = event.get("status")
        raw = event.get("raw")
        hour = _hour(event.get("time"))
        # Avoid scaling trigonometric rounding noise into a spurious signal.
        rows.append(
            {
                "utc_sin": round(sin(tau * hour / 24), 12)
                if hour is not None
                else None,
                "utc_cos": round(cos(tau * hour / 24), 12)
                if hour is not None
                else None,
                "ip_count": ips[ip] if ip else None,
                "user_count": users[user] if isinstance(user, str) and user else None,
                "http_error": int(status >= 400)
                if type(status) is int and 100 <= status <= 599
                else None,
                "bytes": size if type(size) is int and 0 <= size < 2**64 else None,
                "characters": len(raw) if isinstance(raw, str) else None,
            }
        )
    return rows


def analyze(events: list[dict], contamination: float) -> list[dict]:
    """Return event-level outlier candidates from either model, in input order."""
    if type(contamination) not in (float, int) or not 0.01 <= contamination <= 0.20:
        raise ValueError("Expected contamination from 0.01 to 0.20")
    if len(events) > MAX_EVENTS:
        raise ValueError(f"Provide at most {MAX_EVENTS} events per sample")
    sample = [event for event in events if not event.get("error")]
    if len(sample) < MIN_EVENTS:
        return []

    import numpy as np
    from sklearn.ensemble import IsolationForest
    from sklearn.neighbors import LocalOutlierFactor
    from sklearn.preprocessing import StandardScaler

    rows = _features(sample)
    matrix = np.array([list(row.values()) for row in rows], dtype=float)
    known = np.isfinite(matrix)
    usable = known.any(axis=1)
    if usable.sum() < MIN_EVENTS:
        return []
    matrix = matrix[usable][:, known.any(axis=0)]
    values = np.where(np.isnan(matrix), np.nanmedian(matrix, axis=0), matrix)
    values = values[:, np.ptp(values, axis=0) > 0]
    if not values.shape[1]:
        return []
    scaled = StandardScaler().fit_transform(values)

    forest = IsolationForest(random_state=42, n_estimators=100, n_jobs=1)
    global_scores = -forest.fit(scaled).score_samples(scaled)
    # Identical vectors can produce zero-distance neighborhoods and unstable LOF.
    distinct, indices = np.unique(scaled, axis=0, return_inverse=True)
    local = LocalOutlierFactor(
        n_neighbors=min(20, len(distinct) // 2), algorithm="kd_tree", n_jobs=1
    )
    local.fit(distinct)
    local_scores = -local.negative_outlier_factor_[indices.ravel()]
    quantile = 1 - contamination
    by_forest = global_scores > np.quantile(global_scores, quantile)
    by_lof = local_scores > max(1.0, np.quantile(local_scores, quantile))

    source_indices = np.flatnonzero(usable)
    results = []
    for i in np.flatnonzero(by_forest | by_lof):
        index = source_indices[i]
        event = sample[index]
        flags = []
        if by_forest[i]:
            flags.append("Isolation Forest")
        if by_lof[i]:
            flags.append("LOF")
        results.append(
            {
                "id": event["id"],
                "time": event.get("time"),
                "ip": event.get("ip"),
                "forest": float(global_scores[i]),
                "lof": float(local_scores[i]),
                "flag": " + ".join(flags),
                "features": rows[index],
            }
        )
    return results
