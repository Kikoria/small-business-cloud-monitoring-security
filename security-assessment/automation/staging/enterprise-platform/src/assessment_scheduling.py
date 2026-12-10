"""Pure daily occurrence calculation; no external actions."""
from datetime import datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo


def daily_occurrence(policy, now):
    """Latest local day's occurrence, or None before today's start.

    Skip nonexistent wall times; choose first occurrence of ambiguous times.
    No catch-up across local calendar days.
    """
    if not policy['enabled']:
        return None
    if (policy['frequency'], policy['provider'], policy['missed_occurrence_action']) != ('daily', 'external', 'skip'):
        raise ValueError('Unsupported scheduling policy')
    if not policy['require_fresh_enrollment_per_batch']:
        raise ValueError('Fresh enrollment required')
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError('Aware time required')
    zone = ZoneInfo(policy['timezone'])
    local = now.astimezone(zone)
    wall = datetime.combine(local.date(), time.fromisoformat(policy['start_time']))
    if wall.time().tzinfo is not None:
        raise ValueError('Local start time required')
    candidate = wall.replace(tzinfo=zone, fold=0).astimezone(timezone.utc)
    if candidate.astimezone(zone).replace(tzinfo=None) != wall:
        return None
    if candidate > now.astimezone(timezone.utc):
        return None
    return {'occurrence_id': local.date().isoformat(), 'scheduled_at': candidate.isoformat()}
