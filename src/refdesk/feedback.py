"""Validate and rate-limit feedback, then build its CloudEvent and sink log record."""
from __future__ import annotations

import datetime
import math
import re
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass
from types import MappingProxyType

from refdesk.config import FeedbackConfig, GatewayConfig

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_SECRET_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:bearer\s+[A-Za-z0-9._-]{16,}|sk-[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{16,}"
    r"|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[0-9A-Za-z-]{10,}|AKIA[0-9A-Z]{16}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"
    # GitHub fine-grained (`github_pat_<id>_<secret>`) and GitLab personal access tokens (a legacy body can be 20
    # lowercase characters), also inside Markdown `_..._`, where `\b` finds no boundary. The GitHub shape lets
    # identifiers such as `github_pat_expiry_by_repository_daily` pass.
    r"|(?<![A-Za-z0-9])(?:github_pat_[A-Za-z0-9]{11,}_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{20,})"
    r"|\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)(?:\+\w+)?://[^\s]+"
    r")"
)
_TABLE_REF = r"[A-Za-z0-9_.-]{1,256}"
_TABLE_REF_RE = re.compile(_TABLE_REF)
# BigQuery TRIM() removes Unicode White_Space; Python's str.strip() would also remove U+001C..U+001F.
WHITE_SPACE = (
    "\t\n\x0b\x0c\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000"
)
# The MCP input contract for one `related_tables` entry: exactly the strings `unquote_table_ref` turns into a valid
# reference. \uXXXX escapes, because JSON Schema (ECMA-262), pydantic's Rust regex and Python `re` read those alike;
# their `\s` classes differ.
_WHITE_SPACE_CLASS = "[" + "".join(f"\\u{ord(c):04x}" for c in WHITE_SPACE) + "]"
RELATED_TABLE_INPUT_PATTERN = f"^{_WHITE_SPACE_CLASS}*(?:{_TABLE_REF}|`{_TABLE_REF}`){_WHITE_SPACE_CLASS}*$"
_JOB_ID_RE = re.compile(r"^[A-Za-z0-9_:-]{1,128}$")
# A `follows_up` value: the id of an earlier report (feedback.v1 `id`). The MCP input pattern also admits the outer
# white space the normalizer strips, so the advertised schema and the normalizer accept the same strings.
_FEEDBACK_ID = "fb_[0-9a-f]{12,32}"
_FEEDBACK_ID_RE = re.compile(_FEEDBACK_ID)
FOLLOWS_UP_INPUT_PATTERN = f"^{_WHITE_SPACE_CLASS}*(?:{_FEEDBACK_ID})?{_WHITE_SPACE_CLASS}*$"
# What an MCP caller reads when an argument fails one of the input patterns above, in place of pydantic's message,
# which quotes the whole pattern, white-space class included.
INPUT_PATTERN_ERRORS = MappingProxyType({
    FOLLOWS_UP_INPUT_PATTERN: "must be a feedback id such as fb_3daa895224ab4384",
    RELATED_TABLE_INPUT_PATTERN: "must be a table name such as dataset.table or project.dataset.table",
})
_URGENCY_VALUES = frozenset({"low", "normal", "high"})
_IMPACT_VALUES = frozenset({"", "blocked", "worked_around", "friction"})
# Keep the local atom and domain label rules in sync with feedback.v1 and telemetry.v1.
_REQUESTER_EMAIL_RE = re.compile(
    r"(?=[A-Za-z0-9._%+-]{1,64}@)[A-Za-z0-9_%+-]+(?:\.[A-Za-z0-9_%+-]+)*@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:[A-Za-z]{2,63}|[Xx][Nn]--[A-Za-z0-9][A-Za-z0-9-]{0,57}[A-Za-z0-9])"
)
MAX_REQUESTER_EMAIL_CHARS = 254


def is_valid_requester_email(value: object) -> bool:
    if not (isinstance(value, str) and len(value) <= MAX_REQUESTER_EMAIL_CHARS and _REQUESTER_EMAIL_RE.fullmatch(value)):
        return False
    domain = value.rsplit("@", 1)[1]
    for label in domain.split("."):
        low = label.lower()
        if low.startswith("xn--"):
            try:
                decoded = low[4:].encode("ascii").decode("punycode")
            except UnicodeError:
                return False
            # Reject labels whose Punycode payload is empty or ASCII-only.
            if not decoded or decoded.isascii():
                return False
    return True


class FeedbackRejected(ValueError):
    """Feedback input failed validation, PII/row-dump checks, or rate limiting."""


def _wait_text(seconds: int) -> str:
    """`seconds` (1 to 3600) for a person: whole minutes when exact, else "about" the nearest minute."""
    if seconds < 60:
        return "less than a minute"
    minutes = (seconds + 30) // 60
    return f"{'' if seconds % 60 == 0 else 'about '}{minutes} minute{'' if minutes == 1 else 's'}"


class RateLimiter:
    """`feedback.rate_limit_per_hour`: at most `max_per_hour` accepted reports per key (`client:actor_id`; every caller
    of one static key shares one) in any 3600 seconds. A report leaves the window exactly 3600 seconds after it was
    accepted, the moment a refused caller is told it may report again. The count lives in this process's memory: each
    Cloud Run instance keeps its own, and a restart clears it.

    `label` and `unit` word the refusal for another kind of submission (`questions.rate_limit_per_hour` keeps its own
    limiter for answers, so neither kind uses up the other's)."""

    WINDOW_S = 3600.0

    def __init__(self, max_per_hour: int, *, label: str = "Feedback", unit: str = "report"):
        self.max_per_hour = max_per_hour
        self.label = label
        self.unit = unit
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check_and_record(self, key: str, now: float | None = None) -> float:
        """Take one slot for `key` now, or FeedbackRejected; the slot's time, which `release` takes to give it back."""
        with self._lock:
            # Read the clock only while holding the lock: a time read before it could reach the window after a later
            # one, leaving the deque out of order and promising a wait past the hour.
            ts = time.monotonic() if now is None else now
            window = self._hits[key]
            cutoff = ts - self.WINDOW_S
            while window and window[0] <= cutoff:
                window.popleft()
            if len(window) >= self.max_per_hour:
                plural = "" if self.max_per_hour == 1 else "s"
                limit = f"{self.label} rate limit reached ({self.max_per_hour} submission{plural} per hour)."
                if not window:  # a limit of 0 accepts no report, so waiting never helps
                    raise FeedbackRejected(f"{limit} Do not retry; ask the user to follow up directly with their data team.")
                retry_after_s = max(1, math.ceil(self.WINDOW_S - (ts - window[0])))
                raise FeedbackRejected(
                    f"{limit} Next {self.unit} allowed in {_wait_text(retry_after_s)} ({retry_after_s}s). Do not retry "
                    "before then; if it cannot wait, ask the user to follow up directly with their data team."
                )
            window.append(ts)
            return ts

    def release(self, key: str, slot: float) -> None:
        """Give back a slot `check_and_record` took, for a submission that certainly recorded nothing."""
        with self._lock:
            window = self._hits.get(key)
            if window is not None and slot in window:
                window.remove(slot)


def unquote_table_ref(ref: str) -> str:
    """A `related_tables` entry as `v_demand_clusters` reads it: BigQuery-trimmed, one enclosing backtick pair
    removed. The live writer stores exactly this, so a stored row keys like the report that produced it."""
    ref = ref.strip(WHITE_SPACE)
    if len(ref) >= 2 and ref[0] == ref[-1] == "`":
        ref = ref[1:-1]
    return ref


def _check_safe_text(text: str, field_name: str, max_len: int) -> str:
    raw = text or ""
    if raw.count("\t") >= 4 or raw.count("|") >= 4:
        raise FeedbackRejected(f"`{field_name}` looks like a pasted data table; describe the gap without pasting query rows.")
    cleaned = re.sub(r"\s+", " ", raw.strip())
    if len(cleaned) > max_len:
        raise FeedbackRejected(f"`{field_name}` exceeds maximum length of {max_len} characters.")
    if _SECRET_RE.search(cleaned):
        raise FeedbackRejected(f"`{field_name}` appears to contain a secret or token; remove it and retry.")
    if _EMAIL_RE.search(cleaned):
        raise FeedbackRejected(f"`{field_name}` appears to contain an email address; remove personal data and retry.")
    return cleaned


@dataclass(frozen=True)
class FeedbackPayload:
    feedback_id: str
    cloudevent: dict
    log_record: dict


def build_feedback_event(
    *,
    config: GatewayConfig,
    rate_limiter: RateLimiter,
    client: str,
    actor_id: str,
    actor_groups: tuple[str, ...],
    rid: str,
    trace_id: str = "",
    kind: str,
    summary: str,
    urgency: str = "normal",
    impact: str = "",
    goal: str = "",
    missing_entity: str = "",
    stuck_metric: str = "",
    expected_vs_actual: str = "",
    related_tables: list[str] | None = None,
    related_job_id: str = "",
    suggested_grain: str = "",
    requester_email: str = "",
    anonymous: bool = False,
    now_monotonic: float | None = None,
    follows_up: str = "",
) -> FeedbackPayload:
    """`anonymous` (forced by `requester_identity: none`) leaves out every key that joins the record to request or
    query telemetry; the rate limit still counts the real `actor_id`. `requester_email` is recorded only under
    `requester_identity: email`. `follows_up` names an earlier report. Anonymous reports drop it after validating it:
    the earlier report may have been filed before the switch to `none`, with its actor and request ids."""
    fb_cfg = config.feedback
    if not fb_cfg.enabled:
        raise FeedbackRejected("Feedback submission is disabled on this gateway.")
    allowed_kinds = tuple(kind for kind in fb_cfg.allowed_kinds if kind in FeedbackConfig.allowed_kinds)
    if kind not in allowed_kinds:
        raise FeedbackRejected(f"Invalid feedback kind `{kind}`. Allowed: {', '.join(allowed_kinds)}.")
    if urgency not in _URGENCY_VALUES:
        raise FeedbackRejected(f"Invalid urgency `{urgency}`. Allowed: low, normal, high.")
    if impact not in _IMPACT_VALUES:
        raise FeedbackRejected(f"Invalid impact `{impact}`. Allowed: blocked, worked_around, friction.")

    clean_summary = _check_safe_text(summary, "summary", min(fb_cfg.max_summary_chars, 500))
    if len(clean_summary) < 10:
        raise FeedbackRejected("`summary` must be at least 10 characters and describe what data or calculation is needed.")

    clean_goal = _check_safe_text(goal, "goal", 300) if goal else ""
    clean_missing = _check_safe_text(missing_entity, "missing_entity", 160) if missing_entity else ""
    clean_metric = _check_safe_text(stuck_metric, "stuck_metric", 160) if stuck_metric else ""
    clean_expected = _check_safe_text(expected_vs_actual, "expected_vs_actual", 300) if expected_vs_actual else ""
    clean_grain = _check_safe_text(suggested_grain, "suggested_grain", 120) if suggested_grain else ""

    # Every entry is kept or the report refused: dropping a blank or stray-backtick entry would change how many
    # tables the report names, and with it the demand cluster `v_demand_clusters` gives it.
    clean_tables: list[str] = []
    for t in (related_tables or [])[:10]:
        t_clean = unquote_table_ref(t) if isinstance(t, str) else ""
        if not _TABLE_REF_RE.fullmatch(t_clean):
            raise FeedbackRejected(
                f"Invalid table reference {t!r} in `related_tables`: give `dataset.table` or `project.dataset.table`, "
                "optionally in one pair of backticks, with no empty entries."
            )
        clean_tables.append(t_clean)

    clean_job_id = (related_job_id or "").strip()
    if clean_job_id and not _JOB_ID_RE.match(clean_job_id):
        raise FeedbackRejected("Invalid `related_job_id` format.")

    clean_follows_up = follows_up.strip(WHITE_SPACE) if isinstance(follows_up, str) else None
    if clean_follows_up is None or (clean_follows_up and not _FEEDBACK_ID_RE.fullmatch(clean_follows_up)):
        raise FeedbackRejected(
            "Invalid `follows_up`: give the feedback_id of the earlier report (fb_ followed by 12 to 32 lowercase hex "
            "digits), or leave it empty."
        )

    rate_key = f"{client}:{actor_id or 'anon'}"
    anonymous = anonymous or fb_cfg.requester_identity == "none"
    if anonymous:
        # A job id leads to the query event, which names the actor; an earlier report may name it too.
        actor_id = rid = trace_id = clean_job_id = requester_email = clean_follows_up = ""
    elif fb_cfg.requester_identity != "email":
        requester_email = ""
    if requester_email and not is_valid_requester_email(requester_email):
        raise FeedbackRejected("`requester_email` is not a valid email address.")

    source = f"gcp://{config.billing_project}/refdesk"
    for field, value, max_length in (
        ("client", client, 64),
        ("actor_id", actor_id, 64),
        ("rid", rid, 64),
        ("trace_id", trace_id, 64),
        ("source", source, 256),
    ):
        if len(value) > max_length:
            raise FeedbackRejected(f"`{field}` exceeds maximum length of {max_length} characters.")
    if any(len(group) > 128 for group in actor_groups):
        raise FeedbackRejected("`actor_groups` entries must be no more than 128 characters.")

    rate_limiter.check_and_record(rate_key, now=now_monotonic)

    feedback_id = f"fb_{uuid.uuid4().hex[:16]}"
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")

    data: dict = {
        "client": client,
        "kind": kind,
        "urgency": urgency,
        "summary": clean_summary,
    }
    if actor_id:
        data["actor_id"] = actor_id
    if actor_groups:
        data["actor_groups"] = list(actor_groups)
    if rid:
        data["rid"] = rid
    if trace_id:
        data["trace_id"] = trace_id
    if impact:
        data["impact"] = impact
    if clean_goal:
        data["goal"] = clean_goal
    if clean_missing:
        data["missing_entity"] = clean_missing
    if clean_metric:
        data["stuck_metric"] = clean_metric
    if clean_expected:
        data["expected_vs_actual"] = clean_expected
    if clean_tables:
        data["related_tables"] = clean_tables
    if clean_job_id:
        data["related_job_id"] = clean_job_id
    if clean_grain:
        data["suggested_grain"] = clean_grain
    if requester_email:
        data["requester_email"] = requester_email.lower()
    if clean_follows_up:  # only when set, so a report without one is byte-identical to v0.3.3
        data["follows_up"] = clean_follows_up

    cloudevent = {
        "specversion": "1.0",
        "type": "dev.refdesk.feedback.v1",
        "source": source,
        "id": feedback_id,
        "time": now_iso,
        "datacontenttype": "application/json",
        "data": data,
    }

    # Keep empty defaults for scalar sink columns, with request identity omitted for anonymous feedback.
    log_record = {
        "event": "feedback",
        "feedback_id": feedback_id,
        "specversion": "1.0",
        "ce_type": cloudevent["type"],
        "ce_source": cloudevent["source"],
        "ce_time": now_iso,
        "impact": impact,
        "goal": clean_goal,
        "missing_entity": clean_missing,
        "stuck_metric": clean_metric,
        "expected_vs_actual": clean_expected,
        "related_job_id": clean_job_id,
        "suggested_grain": clean_grain,
        "requester_email": "",
        **data,
    }
    if not anonymous:
        log_record.update(actor_id=actor_id, rid=rid, trace_id=trace_id)
    return FeedbackPayload(feedback_id=feedback_id, cloudevent=cloudevent, log_record=log_record)
