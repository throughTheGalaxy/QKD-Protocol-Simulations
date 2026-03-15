# QKD Protocol Simulations

This repository contains Python implementations of four prominent Quantum Key Distribution (QKD) protocols:
**BB84**, **B92**, **E91** (Ekert91), and **SARG04**. The simulations incorporate realistic channel models including
fiber attenuation, Poissonian photon statistics, detector noise (base QBER), and photon‑number‑splitting (PNS) attacks.
Security is evaluated based on QBER thresholds and, for E91, the violation of the CHSH inequality.

The implementations are fully aligned with the requirements of a bachelor thesis and follow the specifications in
ETSI GR QKD 003 where applicable.

## Features

- **BB84**: Four‑state protocol with two bases. Sifting efficiency 50%. Security threshold QBER < 11%.
- **B92**: Two‑state protocol using non‑orthogonal states |0⟩ and |+⟩. Sifting efficiency 25%. Security threshold QBER < 6.4%.
- **E91**: Entanglement‑based protocol with a source in the middle. Bases: Alice (0°, 22.5°, 45°), Bob (22.5°, 45°, 67.5°). Security requires CHSH violation (|S| > 2) and QBER < 14.6%.
- **SARG04**: Four‑state protocol with improved PNS resistance. Sifting based on non‑orthogonal pairs. Security threshold QBER < 14.9%. (SARG04 is considered resistant to PNS attacks even with multi‑photon pulses.)

All protocols support:
- Distance‑dependent channel loss (α = 0.2 dB/km, default)
- Poissonian photon number distribution with mean μ = 0.5 or 2.0
- Base technical noise (QBER = 5%) applied after sifting
- Optional PNS attack: Eve stores one photon from multi‑photon pulses without introducing extra errors.
  (For BB84 and B92, security is automatically considered **insecure** for μ ≥ 2.0 when PNS is enabled – a conservative bound.)
- Optional intercept‑resend eavesdropping (for E91 a simplified random‑bit replacement model is used)

## Requirements

- Python 3.7 or higher
- [NumPy](https://numpy.org/)

## Installation

1. **Clone or download** the repository. Ensure all files (`__init__.py`, `BB84.py`, `B92.py`, `E91.py`, `SARG04.py`) are inside a directory named `qkd_sim`.  
   (If you rename the folder, adjust the import statements accordingly.)

2. **Install the package** (recommended) using pip:
   ```bash
   cd qkd_sim
   pip install -e .