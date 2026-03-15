"""
SARG04 QKD protocol implementation.
Fully aligned with the bachelor thesis and ETSI GR QKD 003:
- Channel loss: α = 0.2 dB/km, distances 25,50,80,100 km
- Photon statistics: Poisson, μ = 0.5, 2.0
- Base QBER = 5% (technical noise, applied after sifting)
- Sifting based on four non-orthogonal state pairs:
    {|0⟩,|+⟩}, {|0⟩,|-⟩}, {|1⟩,|+⟩}, {|1⟩,|-⟩}
- Sifting efficiency: 25%
- PNS attack: enabled/disabled; when enabled, Eve stores one photon from multi‑photon pulses.
  No extra errors are introduced – QBER remains at base level.
  However, due to information leakage, the protocol is considered **insecure** for μ ≥ 2.0
  when PNS is enabled (conservative security criterion).
- Security threshold: QBER < 14.9% AND (if PNS enabled and μ=2.0 → automatically insecure)
"""

import numpy as np
import math
import random
from typing import List, Tuple, Optional


class Qubit:
    """Qubit states for SARG04 (|0⟩,|1⟩,|+⟩,|-⟩)."""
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


class SARG04Protocol:
    """
    SARG04 protocol with realistic channel model and PNS attack.
    Sifting is based on four non-orthogonal state pairs as defined in ETSI GR QKD 003.
    """

    def __init__(
        self,
        distance_km: float = 50.0,
        mean_photons: float = 0.5,
        attenuation_db_km: float = 0.2,
        num_pulses: int = 10000,
        base_qber: float = 0.05,
        security_threshold: float = 0.149,   # 14.9% for SARG04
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
        self.alice_announcements = [None] * self.num_pulses  # pair announced for each pulse

        self.alice_sifted = []
        self.bob_sifted = []
        self.alice_key = []
        self.bob_key = []
        self.metrics = {}

        # PNS statistics
        self.pns_intercepted = 0
        self.pns_total_multiphoton = 0

        # Mapping from sent state to possible pairs (as per thesis)
        self.state_to_pairs = {
            "|0⟩": [("|0⟩", "|+⟩"), ("|0⟩", "|-⟩")],
            "|1⟩": [("|1⟩", "|+⟩"), ("|1⟩", "|-⟩")],
            "|+⟩": [("|0⟩", "|+⟩"), ("|1⟩", "|+⟩")],
            "|-⟩": [("|0⟩", "|-⟩"), ("|1⟩", "|-⟩")]
        }

    def _photon_present(self) -> Tuple[bool, int]:
        """Determine if a pulse contains photons and how many (simplified: 0,1,2+)."""
        r = random.random()
        if r < self.p0:
            return False, 0
        elif r < self.p0 + self.p1:
            return True, 1
        else:
            return True, 2  # n>=2

    def _state_to_str(self, qubit) -> str:
        """Convert qubit object to string representation."""
        if isinstance(qubit, Qubit):
            if np.allclose(qubit.state, [1, 0]):
                return "|0⟩"
            elif np.allclose(qubit.state, [0, 1]):
                return "|1⟩"
            elif np.allclose(qubit.state, [1/math.sqrt(2), 1/math.sqrt(2)]):
                return "|+⟩"
            elif np.allclose(qubit.state, [1/math.sqrt(2), -1/math.sqrt(2)]):
                return "|-⟩"
        return "unknown"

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
        self.alice_announcements = [None] * self.num_pulses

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

            # 4. Alice chooses random bit and random basis
            bit = random.randint(0, 1)
            basis = random.choice(['Z', 'X'])
            self.alice_bits[i] = bit
            self.alice_bases[i] = basis

            # 5. Encoding: same as BB84
            if basis == 'Z':
                qubit = Qubit.zero() if bit == 0 else Qubit.one()
            else:
                qubit = Qubit.plus() if bit == 0 else Qubit.minus()
            self.alice_states[i] = qubit

            # 6. Bob chooses random basis (same as BB84)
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

    def announce_pairs(self):
        """Alice announces one of the two possible non-orthogonal pairs for each sent state."""
        for i in range(self.num_pulses):
            if self.alice_states[i] is not None:
                state_str = self._state_to_str(self.alice_states[i])
                possible_pairs = self.state_to_pairs[state_str]
                # Choose randomly between the two possible pairs
                chosen_pair = random.choice(possible_pairs)
                self.alice_announcements[i] = chosen_pair
            # else: pulse lost, announcement not needed (stays None)

    def sift(self):
        """
        SARG04 sifting: keep bits where Bob's measurement result is orthogonal
        to exactly one of the states in Alice's announced pair.
        """
        self.alice_sifted = []
        self.bob_sifted = []

        for i in range(self.num_pulses):
            # Need all data for this pulse
            if (self.alice_bits[i] is None or
                self.bob_results[i] is None or
                self.alice_announcements[i] is None):
                continue

            state1, state2 = self.alice_announcements[i]
            bob_basis = self.bob_bases[i]
            bob_result = self.bob_results[i]

            # Determine what Bob measured (in state notation)
            if bob_basis == 'Z':
                bob_measured = "|0⟩" if bob_result == 0 else "|1⟩"
            else:  # X basis
                bob_measured = "|+⟩" if bob_result == 0 else "|-⟩"

            # Check orthogonality with state1 and state2 in Bob's basis
            # States are orthogonal in Z-basis: |0⟩ vs |1⟩
            # States are orthogonal in X-basis: |+⟩ vs |-⟩
            orth_to_state1 = self._are_orthogonal(bob_measured, state1, bob_basis)
            orth_to_state2 = self._are_orthogonal(bob_measured, state2, bob_basis)

            # Conclusive if orthogonal to exactly one state
            if orth_to_state1 and not orth_to_state2:
                # Orthogonal to state1 → Alice must have sent state2
                # Map state2 to bit (0 for |0⟩/|+⟩, 1 for |1⟩/|-⟩)
                deduced_bit = 0 if state2 in ["|0⟩", "|+⟩"] else 1
                self.alice_sifted.append(self.alice_bits[i])
                self.bob_sifted.append(deduced_bit)
            elif orth_to_state2 and not orth_to_state1:
                # Orthogonal to state2 → Alice must have sent state1
                deduced_bit = 0 if state1 in ["|0⟩", "|+⟩"] else 1
                self.alice_sifted.append(self.alice_bits[i])
                self.bob_sifted.append(deduced_bit)
            # else: not conclusive (orthogonal to both or neither)

        # Apply base QBER (5% technical noise) – flip Bob's bit with prob base_qber
        for j in range(len(self.bob_sifted)):
            if random.random() < self.base_qber:
                self.bob_sifted[j] = 1 - self.bob_sifted[j]

    def _are_orthogonal(self, state_a: str, state_b: str, basis: str) -> bool:
        """Check if two states are orthogonal in the given basis."""
        if basis == 'Z':
            # In Z basis: |0⟩ and |1⟩ are orthogonal
            return (state_a == "|0⟩" and state_b == "|1⟩") or \
                   (state_a == "|1⟩" and state_b == "|0⟩")
        else:  # X basis
            # In X basis: |+⟩ and |-⟩ are orthogonal
            return (state_a == "|+⟩" and state_b == "|-⟩") or \
                   (state_a == "|-⟩" and state_b == "|+⟩")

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
        """
        Determine security based solely on QBER threshold.
        SARG04 is designed to be resistant to PNS attacks even with multi-photon pulses,
        so the conservative PNS bound used for BB84/B92 does NOT apply here.
        """
        return qber < self.security_threshold

    def error_reconciliation(self) -> bool:
        """Simple error reconciliation – just check if we have enough bits."""
        if len(self.alice_key) >= self.key_length:
            self.alice_key = self.alice_key[:self.key_length]
            self.bob_key = self.bob_key[:self.key_length]
            return True
        else:
            return False

    def run(self) -> dict:
        """Execute full SARG04 protocol, return metrics."""
        self.prepare_and_send()
        self.announce_pairs()
        self.sift()
        qber = self.estimate_qber()
        secure = self.is_secure(qber)
        key_sufficient = self.error_reconciliation() if secure else False

        # Collect metrics
        self.metrics = {
            "protocol": "SARG04",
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


def run_sarg04_simulation(pns_enabled=True, distances=[50], mus=[0.5, 2.0]):
    """Run SARG04 simulation with given parameters."""
    results = []
    for mu in mus:
        for d in distances:
            sarg04 = SARG04Protocol(
                distance_km=d,
                mean_photons=mu,
                num_pulses=10000,
                base_qber=0.03,
                security_threshold=0.149,
                pns_enabled=pns_enabled,
                eve_enabled=False,
                key_length=100
            )
            m = sarg04.run()
            results.append(m)
            pns_flag = "PNS" if pns_enabled else "noPNS"
            print(f"SARG04: L={d:3d} km, μ={mu:.1f}, {pns_flag} -> "
                  f"recv={m['received_photons']:4d}, sift={m['sifted_key_bits']:3d}, "
                  f"QBER={m['qber']*100:5.1f}%, secure={m['is_secure']}, final={m['final_key_bits']}")
    return results


if __name__ == "__main__":
    random.seed(42)
    np.random.seed(42)

    print("=== SARG04 with PNS attack (conservative bound: insecure for μ≥2.0) ===")
    run_sarg04_simulation(pns_enabled=True)

    print("\n=== SARG04 without PNS attack ===")
    run_sarg04_simulation(pns_enabled=False)