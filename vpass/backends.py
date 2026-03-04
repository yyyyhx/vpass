from __future__ import annotations

import hashlib
import importlib
import os
import time
from dataclasses import dataclass
from typing import Any, Protocol


def _now_ms() -> float:
    return time.perf_counter_ns() / 1_000_000.0


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _expand_digest(seed: bytes, out_len: int) -> bytes:
    out = bytearray()
    state = seed
    while len(out) < out_len:
        state = _sha256(state)
        out.extend(state)
    return bytes(out[:out_len])


def _to_bytes(value: bytes | str | bytearray | memoryview | list[int] | tuple[int, ...], field: str) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, memoryview):
        return value.tobytes()
    if isinstance(value, str):
        return bytes.fromhex(value)
    if isinstance(value, (list, tuple)):
        try:
            return bytes(value)
        except Exception as exc:
            raise TypeError(f"{field} list/tuple value is not valid byte values") from exc
    raise TypeError(f"{field} must be bytes or hex string")


@dataclass
class ECUBackendOutput:
    c1: bytes
    c2: bytes
    rev_tag: bytes
    pi_bbs: bytes
    pi_bind: bytes
    timings_ms: dict[str, float]


class ECUCryptoBackend(Protocol):
    @property
    def name(self) -> str:
        ...

    def compute(
        self,
        *,
        window_index: int,
        context: str,
        nym_pub: bytes,
        se_attestation: bytes,
        h_int_ec: bytes,
        m_id_secret: bytes,
        cred_public: bytes,
    ) -> ECUBackendOutput:
        ...


class ProxyECUCryptoBackend:
    def __init__(
        self,
        *,
        bbs_rounds: int = 1800,
        elgamal_rounds: int = 900,
        nizk_rounds: int = 1200,
    ):
        self.bbs_rounds = bbs_rounds
        self.elgamal_rounds = elgamal_rounds
        self.nizk_rounds = nizk_rounds

    @property
    def name(self) -> str:
        return "proxy"

    def _cpu_proxy(self, seed: bytes, rounds: int) -> bytes:
        state = seed
        for i in range(rounds):
            state = _sha256(state + i.to_bytes(4, "big"))
        return state

    def compute(
        self,
        *,
        window_index: int,
        context: str,
        nym_pub: bytes,
        se_attestation: bytes,
        h_int_ec: bytes,
        m_id_secret: bytes,
        cred_public: bytes,
    ) -> ECUBackendOutput:
        timings: dict[str, float] = {}

        t0 = _now_ms()
        bbs_seed = b"bbs|" + m_id_secret + nym_pub + str(window_index).encode()
        bbs_core = self._cpu_proxy(bbs_seed, self.bbs_rounds)
        pi_bbs = _expand_digest(b"pi_bbs|" + bbs_core, 288)
        timings["bbs_prove_ms"] = _now_ms() - t0

        t0 = _now_ms()
        elg_seed = b"elg|" + m_id_secret + str(window_index).encode() + context.encode()
        elg_core = self._cpu_proxy(elg_seed, self.elgamal_rounds)
        c1 = _expand_digest(b"c1|" + elg_core, 48)
        c2 = _expand_digest(b"c2|" + elg_core, 48)
        rev_tag = _expand_digest(b"rev|" + str(window_index).encode() + m_id_secret, 48)
        timings["elgamal_enc_ms"] = _now_ms() - t0

        t0 = _now_ms()
        bind_seed = b"nizk|" + pi_bbs + c1 + c2 + rev_tag + nym_pub + se_attestation + h_int_ec
        bind_core = self._cpu_proxy(bind_seed, self.nizk_rounds)
        pi_bind = _expand_digest(b"pi_bind|" + bind_core, 160)
        timings["nizk_bind_ms"] = _now_ms() - t0

        return ECUBackendOutput(
            c1=c1,
            c2=c2,
            rev_tag=rev_tag,
            pi_bbs=pi_bbs,
            pi_bind=pi_bind,
            timings_ms=timings,
        )


class PairingAdapterECUCryptoBackend:
    """
    Adapter backend for plugging a real BBS+/pairing implementation.

    Expected module contract:
    - module exposes `compute_wobj_components(**kwargs) -> dict`
    - required dict keys: c1, c2, rev_tag, pi_bbs, pi_bind
      each value can be bytes or hex string
    - optional dict key: timings_ms (dict with bbs_prove_ms/elgamal_enc_ms/nizk_bind_ms)
    - optional function: `verify_wobj_components(**kwargs) -> bool` for verifier-side proof checks

    If the native module cannot be loaded and strict mode is disabled,
    this backend falls back to the simulated proxy backend for structural validation.
    """

    def __init__(
        self,
        *,
        module_name: str | None = None,
        strict: bool = False,
        bbs_rounds: int = 1800,
        elgamal_rounds: int = 900,
        nizk_rounds: int = 1200,
    ):
        self.module_name = module_name or os.getenv("VPASS_PAIRING_ADAPTER", "vpass_pairing_adapter")
        self.strict = strict
        self._proxy = ProxyECUCryptoBackend(
            bbs_rounds=bbs_rounds,
            elgamal_rounds=elgamal_rounds,
            nizk_rounds=nizk_rounds,
        )
        self._module: Any | None = None
        self._compute_fn: Any | None = None

        try:
            self._module = importlib.import_module(self.module_name)
            self._compute_fn = getattr(self._module, "compute_wobj_components")
            if not callable(self._compute_fn):
                raise TypeError("compute_wobj_components is not callable")
        except Exception as exc:  # pragma: no cover - optional integration path
            if strict:
                raise RuntimeError(
                    f"failed to load pairing adapter module '{self.module_name}': {exc}"
                ) from exc
            self._module = None
            self._compute_fn = None

    @property
    def name(self) -> str:
        if self._compute_fn is None:
            return "pairing-adapter(fallback-proxy)"
        return f"pairing-adapter({self.module_name})"

    def compute(
        self,
        *,
        window_index: int,
        context: str,
        nym_pub: bytes,
        se_attestation: bytes,
        h_int_ec: bytes,
        m_id_secret: bytes,
        cred_public: bytes,
    ) -> ECUBackendOutput:
        if self._compute_fn is None:
            return self._proxy.compute(
                window_index=window_index,
                context=context,
                nym_pub=nym_pub,
                se_attestation=se_attestation,
                h_int_ec=h_int_ec,
                m_id_secret=m_id_secret,
                cred_public=cred_public,
            )

        result = self._compute_fn(
            window_index=window_index,
            context=context,
            nym_pub=nym_pub,
            se_attestation=se_attestation,
            h_int_ec=h_int_ec,
            m_id_secret=m_id_secret,
            cred_public=cred_public,
        )
        if not isinstance(result, dict):
            raise TypeError("adapter result must be a dict")

        timings = result.get("timings_ms", {})
        if not isinstance(timings, dict):
            raise TypeError("timings_ms must be a dict")

        return ECUBackendOutput(
            c1=_to_bytes(result["c1"], "c1"),
            c2=_to_bytes(result["c2"], "c2"),
            rev_tag=_to_bytes(result["rev_tag"], "rev_tag"),
            pi_bbs=_to_bytes(result["pi_bbs"], "pi_bbs"),
            pi_bind=_to_bytes(result["pi_bind"], "pi_bind"),
            timings_ms={
                "bbs_prove_ms": float(timings.get("bbs_prove_ms", 0.0)),
                "elgamal_enc_ms": float(timings.get("elgamal_enc_ms", 0.0)),
                "nizk_bind_ms": float(timings.get("nizk_bind_ms", 0.0)),
            },
        )


def resolve_ecu_backend(
    *,
    backend_name: str = "proxy",
    backend_module: str | None = None,
    strict_backend: bool = False,
    bbs_rounds: int = 1800,
    elgamal_rounds: int = 900,
    nizk_rounds: int = 1200,
) -> ECUCryptoBackend:
    name = backend_name.strip().lower()
    if name == "proxy":
        return ProxyECUCryptoBackend(
            bbs_rounds=bbs_rounds,
            elgamal_rounds=elgamal_rounds,
            nizk_rounds=nizk_rounds,
        )
    if name in {"pairing", "pairing-adapter"}:
        return PairingAdapterECUCryptoBackend(
            module_name=backend_module,
            strict=strict_backend,
            bbs_rounds=bbs_rounds,
            elgamal_rounds=elgamal_rounds,
            nizk_rounds=nizk_rounds,
        )
    raise ValueError(f"unknown ECU backend: {backend_name}")
