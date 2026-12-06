"""Filters shared by the Omada roles (loaded with the omada_controller role, which every play includes)."""


def _same(existing, desired):
    if isinstance(desired, dict):
        if not isinstance(existing, dict):
            return False
        # Keys the controller does not echo back cannot be compared and are ignored.
        return all(_same(existing[k], v) for k, v in desired.items() if k in existing)
    if isinstance(desired, (list, tuple)):
        return (isinstance(existing, (list, tuple)) and len(existing) == len(desired)
                and all(_same(e, d) for e, d in zip(existing, desired)))
    if desired is None:
        return existing in (None, "", [], {})
    # The API mixes "3" / 3 / true / "true" between responses and requests
    return str(existing).lower() == str(desired).lower()


def omada_matches(existing, desired):
    """True if every key of `desired` that the controller returns has the same value in `existing`."""
    return _same(existing, desired)


class FilterModule(object):
    def filters(self):
        return {"omada_matches": omada_matches}
