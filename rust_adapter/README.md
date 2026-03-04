# V-PASS Cryptographic Backend (Rust)

This module provides the core cryptographic primitives for V-PASS, implemented in Rust for optimal performance on embedded platforms like the Raspberry Pi 5.

## Components

The backend implements the following operations:

1. **BBS+ Signature Proof of Knowledge**: Provides the foundational anonymous credential used for pseudonym derivation. It reveals the necessary pseudonym properties while keeping the long-term enrollment identity hidden.
2. **ElGamal-like Ciphertext Generation**: Constructs a rerandomized ciphertext in the G1 group, derived from the vehicle's secret witness, to support conditional accountability.
3. **NIZK Binding Proof**: A non-interactive Schnorr-style proof that ensures the consistency of the shared witness across the BBS+ proof and the ElGamal ciphertext.
4. **Deterministic Revocation Tags**: Efficient, point-based tags derived from the context and window index to allow one-pass revocation checks.

## Dependency Note

- **`bbs` crate**: Used for BBS+ operations.
- **`bls12_381` crate**: Used for underlying pairing-friendly curve arithmetic.
- **`PyO3` / `maturin`**: Facilitates the Python-Rust FFI.

## Integration

The module is exposed to Python as `vpass_pairing_adapter_real`. It follows the pluggable backend contract defined in `vpass/backends.py`.

### Functions
- `compute_wobj_components(...)`: Main entry point for the ECU to generate the V-PASS Window Object.
- `verify_wobj_components(...)`: Utility for verifiers to check the algebraic validity of the proof components.
