"""Deterministic payload canonicalizer with DECIMAL(18,4) and timezone normalization."""

from __future__ import annotations

import decimal
import hashlib
import json
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import yaml

_ROUNDING_MODES: dict[str, str] = {
    "ROUND_HALF_EVEN": decimal.ROUND_HALF_EVEN,
    "ROUND_HALF_UP": decimal.ROUND_HALF_UP,
    "ROUND_DOWN": decimal.ROUND_DOWN,
    "ROUND_UP": decimal.ROUND_UP,
}


@dataclass(frozen=True, slots=True)
class ParityPolicy:
    """Declarative parity comparison policy loaded from catalog/parity_policies.yaml."""

    decimal_precision: int = 18
    decimal_scale: int = 4
    rounding: str = "ROUND_HALF_EVEN"
    reference_timezone: str = "America/Manaus"
    supported_timezones: tuple[str, ...] = ("America/Manaus", "America/Sao_Paulo", "UTC")
    volatile_fields_allowlist: frozenset[str] = frozenset(
        {"request_id", "trace_id", "span_id", "generated_at", "server_timestamp"}
    )
    p95_max_regression_ratio: Decimal = Decimal("1.2500")
    hash_buckets: int = 64

    def __post_init__(self) -> None:
        if self.rounding not in _ROUNDING_MODES:
            raise ValueError(f"Unsupported rounding mode: {self.rounding}")
        if self.reference_timezone not in self.supported_timezones:
            raise ValueError(
                f"reference_timezone '{self.reference_timezone}' must be in supported_timezones"
            )
        for tz_name in self.supported_timezones:
            ZoneInfo(tz_name)

    @classmethod
    def from_yaml(cls, path: Path | str) -> ParityPolicy:
        """Load and validate ParityPolicy from a YAML file."""
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Parity policy YAML root must be a mapping.")
        return cls(
            decimal_precision=int(raw.get("decimal_precision", 18)),
            decimal_scale=int(raw.get("decimal_scale", 4)),
            rounding=str(raw.get("rounding", "ROUND_HALF_EVEN")),
            reference_timezone=str(raw.get("reference_timezone", "America/Manaus")),
            supported_timezones=tuple(
                str(tz)
                for tz in raw.get(
                    "supported_timezones", ["America/Manaus", "America/Sao_Paulo", "UTC"]
                )
            ),
            volatile_fields_allowlist=frozenset(
                str(f) for f in raw.get("volatile_fields_allowlist", [])
            ),
            p95_max_regression_ratio=Decimal(str(raw.get("p95_max_regression_ratio", "1.2500"))),
            hash_buckets=int(raw.get("hash_buckets", 64)),
        )


class Canonicalizer:
    """Normalizes SQL rows and REST payloads for zero-false-positive parity diffing."""

    def __init__(self, policy: ParityPolicy | None = None) -> None:
        self._policy = policy or ParityPolicy()
        self._quant = Decimal(10) ** -self._policy.decimal_scale
        self._rounding = _ROUNDING_MODES[self._policy.rounding]

    @property
    def policy(self) -> ParityPolicy:
        return self._policy

    def quantize_decimal(
        self, value: Decimal | str | int | float, *, allow_float: bool = False
    ) -> Decimal:
        """Convert and quantize a monetary value strictly without IEEE-754 float coercion."""
        if isinstance(value, bool):
            raise TypeError("Boolean value is invalid for monetary parity.")
        if isinstance(value, float):
            if not allow_float:
                raise TypeError(
                    "Binary float forbidden for monetary parity; pass Decimal or str."
                )
            dec = Decimal(str(value))
        elif isinstance(value, Decimal):
            dec = value
        elif isinstance(value, (int, str)):
            try:
                dec = Decimal(str(value).strip())
            except InvalidOperation as exc:
                raise ValueError(f"Invalid decimal literal: {value!r}") from exc
        else:
            raise TypeError(f"Unsupported monetary value type: {type(value).__name__}")

        if not dec.is_finite():
            raise ValueError(f"Non-finite decimal value is forbidden: {value!r}")
        return dec.quantize(self._quant, rounding=self._rounding)

    def normalize_timestamp(
        self, ts_value: str | datetime, *, target_tz: str | None = None
    ) -> tuple[str, str]:
        """Normalize an ISO-8601 timestamp or aware datetime to UTC ISO and target business date."""
        tz_name = target_tz or self._policy.reference_timezone
        if tz_name not in self._policy.supported_timezones:
            raise ValueError(f"Unsupported timezone '{tz_name}' for parity normalization.")

        if isinstance(ts_value, datetime):
            dt = ts_value
        elif isinstance(ts_value, str):
            raw = ts_value.strip()
            if raw.endswith("Z"):
                raw = f"{raw[:-1]}+00:00"
            dt = datetime.fromisoformat(raw)
        else:
            raise TypeError(f"Unsupported timestamp type: {type(ts_value).__name__}")

        if dt.tzinfo is None or dt.utcoffset() is None:
            raise ValueError("Naive timestamps without timezone offset are forbidden.")

        utc_dt = dt.astimezone(UTC)
        local_dt = utc_dt.astimezone(ZoneInfo(tz_name))
        utc_iso = utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        return utc_iso, local_dt.date().isoformat()

    def _canonicalize_value(
        self,
        value: Any,
        *,
        field_name: str | None,
        monetary_fields: Collection[str],
        timestamp_fields: Collection[str],
        list_sort_keys: Mapping[str, str],
    ) -> Any:
        if isinstance(value, Mapping):
            out: dict[str, Any] = {}
            for key in sorted(str(k) for k in value):
                if key in self._policy.volatile_fields_allowlist:
                    continue
                out[key] = self._canonicalize_value(
                    value[key],
                    field_name=key,
                    monetary_fields=monetary_fields,
                    timestamp_fields=timestamp_fields,
                    list_sort_keys=list_sort_keys,
                )
            return out

        if isinstance(value, list):
            items = [
                self._canonicalize_value(
                    item,
                    field_name=None,
                    monetary_fields=monetary_fields,
                    timestamp_fields=timestamp_fields,
                    list_sort_keys=list_sort_keys,
                )
                for item in value
            ]
            if field_name and field_name in list_sort_keys:
                sort_key = list_sort_keys[field_name]
                items.sort(
                    key=lambda item: (
                        str(item.get(sort_key, "")) if isinstance(item, dict) else str(item)
                    )
                )
            return items

        if value is None:
            return None

        if field_name in monetary_fields:
            quantized = self.quantize_decimal(value)
            return f"{quantized:.{self._policy.decimal_scale}f}"

        if field_name in timestamp_fields and isinstance(value, (str, datetime)):
            utc_iso, _ = self.normalize_timestamp(value)
            return utc_iso

        if isinstance(value, Decimal):
            return f"{self.quantize_decimal(value):.{self._policy.decimal_scale}f}"

        return value

    def canonicalize_record(
        self,
        record: Mapping[str, Any],
        *,
        monetary_fields: Collection[str] = ("amount_brl",),
        timestamp_fields: Collection[str] = ("event_ts_utc",),
        list_sort_keys: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Return a deterministic canonical representation of a SQL row or JSON payload."""
        result = self._canonicalize_value(
            record,
            field_name=None,
            monetary_fields=monetary_fields,
            timestamp_fields=timestamp_fields,
            list_sort_keys=list_sort_keys or {},
        )
        assert isinstance(result, dict)
        return result

    def canonical_sha256(
        self,
        record: Mapping[str, Any],
        *,
        monetary_fields: Collection[str] = ("amount_brl",),
        timestamp_fields: Collection[str] = ("event_ts_utc",),
        list_sort_keys: Mapping[str, str] | None = None,
    ) -> str:
        """Compute deterministic SHA-256 digest of a canonicalized record."""
        canonical = self.canonicalize_record(
            record,
            monetary_fields=monetary_fields,
            timestamp_fields=timestamp_fields,
            list_sort_keys=list_sort_keys,
        )
        encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()
