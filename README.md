# ASCON Hardware Implementation

Hardware Security course project — NIST SP 800-232 Lightweight Cryptography.

Implements ASCON-128 authenticated encryption and ASCON-Hash in VHDL and Python.

## Contents
- `ascon.py` — Python software implementation (ASCON-128 AEAD + Hash)
- `generate_test_vectors.py` — test vector generator
- `hardware/` — RTL source files (Vivado 2025.2, Artix-7 xc7a35tcpg236-1)

## Results
- 1,296 KAT test cases: **PASS**
- LUT utilization: 11.65% (2,424 / 20,800)
