"""
BB84 QKD protocol implementation.
Fully aligned with the bachelor thesis:
- Channel loss: α = 0.2 dB/km, distances 25,50,80,100 km
- Photon statistics: Poisson, μ = 0.5, 2.0
- Base QBER = 5% (technical noise, applied after sifting)
- Sifting efficiency: 50% (matching bases)
- PNS attack: enabled/disabled; when enabled, Eve stores one photon from multi‑photon pulses.
  No extra errors are introduced – QBER remains at base level.
  However, due to information leakage, the protocol is considered **insecure** for μ ≥ 2.0
  when PNS is enabled (conservative security criterion).
- Security threshold: QBER < 11% AND (if PNS enabled and μ=2.0 → automatically insecure)
"""

import numpy as np
import math
import random
from typing import List, Tuple, Optional


class Qubit:
    """Qubit states for BB84 (|0⟩,|1⟩,|+⟩,|-⟩)."""
    def __init__(self, alpha: complex = 1+0j, beta: complex = 0+0j):
        self.state = np.array([alpha, beta], dtype=complex)
        norm = np.sqrt(np.abs(alpha)**2 + np.abs(beta)**2)
        if norm > 0:
            self.state /= norm

    @classmethod
    def zero(cls):
        return cls(1, 0)

    @classmethod
    def one(cls):
        return cls(0, 1)

    @classmethod
    def plus(cls):
        return cls(1/math.sqrt(2), 1/math.sqrt(2))

    @classmethod
    def minus(cls):
        return cls(1/math.sqrt(2), -1/math.sqrt(2))

    def measure_computational(self) -> int:
        """Measure in Z‑basis: outcome 0 → |0⟩, 1 → |1⟩."""
        prob0 = np.abs(self.state[0])**2
        if random.random() < prob0:
            self.state = np.array([1, 0], dtype=complex)  # collapse to |0⟩
            return 0
        else:
            self.state = np.array([0, 1], dtype=complex)  # collapse to |1⟩
            return 1

    def measure_hadamard(self) -> int:
        """Measure in X‑basis: outcome 0 → |+⟩, 1 → |-⟩."""
        alpha, beta = self.state
        plus_amp = (alpha + beta) / math.sqrt(2)
        minus_amp = (alpha - beta) / math.sqrt(2)
        prob_plus = np.abs(plus_amp)**2
        if random.random() < prob_plus:
            self.state = np.array([1/math.sqrt(2), 1/math.sqrt(2)], dtype=complex)
            return 0
        else:
            self.state = np.array([1/math.sqrt(2), -1/math.sqrt(2)], dtype=complex)
            return 1


class QuantumChannel:
    """Quantum channel with loss, noise and intercept‑resend (simplified)."""
    def __init__(self, error_rate: float = 0.0, eavesdrop_rate: float = 0.0):
        self.error_rate = error_rate
        self.eavesdrop_rate = eavesdrop_rate
        self.eavesdropper_data = []

    def send(self, qubit: Qubit) -> Qubit:
        """Transmit qubit, apply noise and eavesdropping."""
        result = Qubit(qubit.state[0], qubit.state[1])

        # Eve intercept‑resend (optional, separate from PNS)
        if random.random() < self.eavesdrop_rate:
            if random.random() < 0.5:
                # Measure in Z basis
                prob0 = np.abs(result.state[0])**2
                eve_res = 0 if random.random() < prob0 else 1
                result = Qubit.zero() if eve_res == 0 else Qubit.one()
            else:
                # Measure in X basis
                x_res = result.measure_hadamard()
                result = Qubit.plus() if x_res == 0 else Qubit.minus()
            self.eavesdropper_data.append(1)

        # Channel noise (bit‑flip)
        if random.random() < self.error_rate:
            alpha, beta = result.state
            result.state = np.array([beta, alpha], dtype=complex)

        return result


class BB84Protocol:
    """
    BB84 protocol with realistic channel model and PNS attack.
    PNS attack does NOT introduce additional QBER – only information leakage.
    Security is determined by:
        - QBER < 11%
        - If PNS enabled AND mean_photons >= 2.0 → automatically insecure (conservative bound).
    """

    def __init__(
        self,
        distance_km: float = 50.0,
        mean_photons: float = 0.5,
        attenuation_db_km: float = 0.2,
        num_pulses: int = 10000,
        base_qber: float = 0.03,
        security_threshold: float = 0.11,
        pns_enabled: bool = False,
        eve_enabled: bool = False,
        eve_intercept_rate: float = 0.0,
        key_length: int = 100,
    ):
        self.distance_km = distance_km
        self.mean_photons = mean_photons
        self.attenuation_db_km = attenuation_db_km
        self.num_pulses = num_pulses
        self.base_qber = base_qber
        self.security_threshold = security_threshold
        self.pns_enabled = pns_enabled
        self.key_length = key_length

        # Channel object for noise/Eve (intercept‑resend)
        self.channel = QuantumChannel(
            error_rate=0.0,
            eavesdrop_rate=eve_intercept_rate if eve_enabled else 0.0
        )

        # Poisson statistics
        self.p0 = math.exp(-mean_photons)
        self.p1 = mean_photons * math.exp(-mean_photons)
        self.pmulti = 1 - self.p0 - self.p1

        # Transmission probability per photon (whole distance)
        self.eta = 10 ** (-attenuation_db_km * distance_km / 10)

        # Data storage – all lists will have length = num_pulses, with None for missing events
        self.alice_bits = [None] * self.num_pulses
        self.alice_bases = [None] * self.num_pulses
        self.alice_states = [None] * self.num_pulses
        self.bob_bases = [None] * self.num_pulses
        self.bob_results = [None] * self.num_pulses

        self.alice_sifted = []
        self.bob_sifted = []
        self.alice_key = []
        self.bob_key = []
        self.metrics = {}

        # PNS statistics
        self.pns_intercepted = 0
        self.pns_total_multiphoton = 0

    def _photon_present(self) -> Tuple[bool, int]:
        """Determine if a pulse contains photons and how many (simplified: 0,1,2+)."""
        r = random.random()
        if r < self.p0:
            return False, 0
        elif r < self.p0 + self.p1:
            return True, 1
        else:
            return True, 2  # n>=2

    def prepare_and_send(self):
        """Alice prepares and sends qubits; record data for every pulse."""
        # Reset per‑run counters
        self.pns_intercepted = 0
        self.pns_total_multiphoton = 0
        self.alice_bits = [None] * self.num_pulses
        self.alice_bases = [None] * self.num_pulses
        self.alice_states = [None] * self.num_pulses
        self.bob_bases = [None] * self.num_pulses
        self.bob_results = [None] * self.num_pulses

        for i in range(self.num_pulses):
            # 1. Photon presence and number
            has_photon, n_photons = self._photon_present()
            if not has_photon:
                continue

            # 2. Channel loss (fibre attenuation)
            if random.random() > self.eta:
                continue

            # 3. PNS attack: only information leakage, no disturbance
            if self.pns_enabled and n_photons >= 2:
                self.pns_total_multiphoton += 1
                self.pns_intercepted += 1
                # Eve stores a photon; she will measure it later.
                # Since bases are not revealed in BB84 at this stage, she has to guess,
                # but with multi‑photon pulses she can get full information without errors.
                # This does NOT affect Bob's measurement.

            # 4. Alice chooses random bit and random basis
            bit = random.randint(0, 1)
            basis = random.choice(['Z', 'X'])
            self.alice_bits[i] = bit
            self.alice_bases[i] = basis

            # 5. Encoding: 0/1 -> |0⟩/|1⟩ for Z basis, |+⟩/|-⟩ for X basis
            if basis == 'Z':
                qubit = Qubit.zero() if bit == 0 else Qubit.one()
            else:
                qubit = Qubit.plus() if bit == 0 else Qubit.minus()
            self.alice_states[i] = qubit

            # 6. Bob chooses random basis
            bob_basis = random.choice(['Z', 'X'])
            self.bob_bases[i] = bob_basis

            # 7. Send through channel
            received = self.channel.send(qubit)

            # 8. Bob measures in his chosen basis
            if bob_basis == 'Z':
                result = received.measure_computational()
            else:
                result = received.measure_hadamard()
            self.bob_results[i] = result

    def sift(self):
        """BB84 sifting: keep bits where Alice's and Bob's bases match."""
        self.alice_sifted = []
        self.bob_sifted = []

        for i in range(self.num_pulses):
            if (self.alice_bits[i] is not None and
                self.bob_results[i] is not None and
                self.alice_bases[i] == self.bob_bases[i]):
                self.alice_sifted.append(self.alice_bits[i])
                self.bob_sifted.append(self.bob_results[i])

        # Apply base QBER (5% technical noise) – flip Bob's bit with prob base_qber
        for j in range(len(self.bob_sifted)):
            if random.random() < self.base_qber:
                self.bob_sifted[j] = 1 - self.bob_sifted[j]

    def estimate_qber(self, test_fraction: float = 0.2) -> float:
        """Estimate QBER using a random subset of sifted bits."""
        if len(self.alice_sifted) < 10:
            return 1.0

        test_size = max(1, int(len(self.alice_sifted) * test_fraction))
        indices = random.sample(range(len(self.alice_sifted)), test_size)

        errors = 0
        for idx in indices:
            if self.alice_sifted[idx] != self.bob_sifted[idx]:
                errors += 1

        qber = errors / test_size

        # Remove test bits
        keep = [i for i in range(len(self.alice_sifted)) if i not in set(indices)]
        self.alice_key = [self.alice_sifted[i] for i in keep]
        self.bob_key = [self.bob_sifted[i] for i in keep]

        return qber

    def is_secure(self, qber: float) -> bool:
        """Determine security according to QBER and PNS vulnerability."""
        if qber >= self.security_threshold:
            return False
        # Conservative bound: if PNS is enabled and mean photons >= 2.0,
        # Eve can obtain significant information without disturbing the channel.
        # Therefore the protocol is considered insecure even if QBER is low.
        if self.pns_enabled and self.mean_photons >= 2.0:
            return False
        return True

    def error_reconciliation(self) -> bool:
        """Simple error reconciliation – just check if we have enough bits."""
        if len(self.alice_key) >= self.key_length:
            self.alice_key = self.alice_key[:self.key_length]
            self.bob_key = self.bob_key[:self.key_length]
            return True
        else:
            return False

    def run(self) -> dict:
        """Execute full BB84 protocol, return metrics."""
        self.prepare_and_send()
        self.sift()
        qber = self.estimate_qber()
        secure = self.is_secure(qber)
        key_sufficient = self.error_reconciliation() if secure else False

        # Collect metrics
        self.metrics = {
            "protocol": "BB84",
            "distance_km": self.distance_km,
            "mean_photons": self.mean_photons,
            "num_pulses": self.num_pulses,
            "eta": self.eta,
            "pulses_with_photons": sum(1 for b in self.alice_bits if b is not None),
            "received_photons": sum(1 for r in self.bob_results if r is not None),
            "sifted_key_bits": len(self.alice_sifted),
            "qber": qber,
            "security_threshold": self.security_threshold,
            "is_secure": secure,
            "pns_enabled": self.pns_enabled,
            "pns_multiphoton_pulses": self.pns_total_multiphoton,
            "pns_intercepted": self.pns_intercepted,
            "final_key_bits": len(self.alice_key),
            "key_sufficient": key_sufficient,
        }
        return self.metrics


def run_bb84_simulation(pns_enabled=True, distances=[50], mus=[0.5, 2.0]):
    """Run BB84 simulation with given parameters."""
    results = []
    for mu in mus:
        for d in distances:
            bb84 = BB84Protocol(
                distance_km=d,
                mean_photons=mu,
                num_pulses=10000,
                base_qber=0.05,
                security_threshold=0.11,
                pns_enabled=pns_enabled,
                eve_enabled=False,
                key_length=100
            )
            m = bb84.run()
            results.append(m)
            pns_flag = "PNS" if pns_enabled else "noPNS"
            print(f"BB84: L={d:3d} km, μ={mu:.1f}, {pns_flag} -> "
                  f"recv={m['received_photons']:4d}, sift={m['sifted_key_bits']:3d}, "
                  f"QBER={m['qber']*100:5.1f}%, secure={m['is_secure']}, final={m['final_key_bits']}")
    return results


if __name__ == "__main__":


    print("=== BB84 with PNS attack (conservative bound: insecure for μ≥2.0) ===")
    run_bb84_simulation(pns_enabled=True)

    print("\n=== BB84 without PNS attack ===")
    run_bb84_simulation(pns_enabled=False)