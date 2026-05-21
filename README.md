# Artifact Evaluation: V-PASS

This repository contains the source code and experimental scripts for **V-PASS: Sybil-Resistant Pseudonym Self-Provisioning for V2X (WiSec' 26)**. This artifact provides a functional prototype of the V-PASS protocol, including the hardware-anchored rate-limiting (SEService), the ECU-side cryptographic proof generation (ECUService), and the decentralized verification logic.

## Overview

The artifact is organized as follows:
- `vpass/`: Core protocol implementation (SE logic, ECU logic, and Verifier).
- `rust_adapter/`: High-performance Rust implementation of the pairing-based cryptographic operations (BBS+ and NIZK binding proofs).
- `run_microbench.py`: Script to reproduce the micro-benchmark results for SE and ECU operations.
- `run_end_to_end.py`: Script to reproduce the end-to-end performance results and demonstrate the "two-loop" optimization.
- `run_amortization.py`: Script to analyze bandwidth efficiency compared to traditional VPKI baselines.
- `verify_sybil_resistance.py`: Script to demonstrate the hardware-enforced Sybil resistance.

## Requirements

### Hardware
While these scripts can run on most Linux/macOS systems for functional validation, our paper's results were measured on a **Raspberry Pi 5** (8GB RAM) to represent constrained automotive hardware.

### Software
- Python 3.10+
- Rust toolchain (for the high-performance pairing backend)
- GCC/Clang (for building Python extensions)

## Installation and Setup

1. **Environment Setup**
   ```bash
   # Create and activate a virtual environment
   python3 -m venv .venv
   source .venv/bin/activate

   # Install Python dependencies
   pip install -r requirements.txt
   ```

2. **Building the Cryptographic Backend**
   V-PASS requires a pairing-friendly cryptographic backend. We provide a Rust implementation that can be compiled as a Python module:
   ```bash
   cd rust_adapter
   pip install maturin
   maturin develop --release
   cd ..
   ```

3. **Verification**
   Run the following command to ensure the backend is correctly linked:
   ```bash
   python3 -c "import vpass_pairing_adapter_real as m; print('Backend loaded:', hasattr(m, 'compute_wobj_components'))"
   ```

## Reproducing Paper Results

### 1. Micro-benchmarks (Table 2 & 3)
Reproduce processing latencies for different components:
```bash
python3 run_microbench.py --trials 1000 --ecu-backend pairing --ecu-backend-module vpass_pairing_adapter_real --strict-ecu-backend
```

### 2. End-to-End Performance (Figure 8)
Demonstrate the performance of the initialization loop vs. the steady-state loop:
```bash
python3 run_end_to_end.py --messages 1000 --ecu-backend pairing --ecu-backend-module vpass_pairing_adapter_real --strict-ecu-backend
```

### 3. Bandwidth Amortization (Figure 9)
Compare V-PASS communication overhead with traditional VPKI:
```bash
python3 run_amortization.py --k-list 1,5,10,20,50,100 --ecu-backend pairing --ecu-backend-module vpass_pairing_adapter_real --strict-ecu-backend
```

### 4. Sybil Resistance Verification
Verify that the Secure Element (SE) enforces a strict "one-pseudonym-per-window" policy even under concurrent requests:
```bash
python3 verify_sybil_resistance.py --attempts 50
```

## Security Note
This artifact is a research prototype designed for performance evaluation and functional demonstration. Key management and long-term secret storage are implemented using simulated interfaces compatible with automotive Secure Elements (SE) and Hardware Security Modules (HSM).
