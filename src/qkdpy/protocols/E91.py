"""
E91 QKD protocol – вероятностная модель на основе корреляции cos²(Δθ).
- Источник в середине, симметричные потери, p_src = 0.0065, 100 000 импульсов накачки.
- Базы Алисы: 0°, 22.5°, 45°; Боба: 22.5°, 45°, 67.5°.
- Просеивание: оставляем пары с совпадающими базами (22.5°/22.5° и 45°/45°) → 2/9 всех пар.
- CHSH‑тест по парам (0°-22.5°), (0°-67.5°), (45°-22.5°), (45°-67.5°).
- Базовая QBER = 5% добавляется после просеивания.
- Атака Евы: перехват‑перепосыл с вероятностью eve_rate (упрощённо: замена результата Боба на случайный).
- Безопасность: нарушение CHSH (|S| > 2) И QBER < 14.6% (критический порог для E91).
- При невыполнении условий ключ отбрасывается.
"""

import numpy as np
import math
import random
from typing import List, Tuple, Optional
from dataclasses import dataclass


@dataclass
class BellTestResult:
    s_value: float
    is_violated: bool
    correlations: dict
    valid_pairs: int


class E91Protocol:
    def __init__(
        self,
        distance_km: float = 50.0,
        attenuation_db_km: float = 0.2,
        p_src: float = 0.0065,
        num_pump_pulses: int = 100000,
        base_qber: float = 0.05,
        qber_threshold: float = 0.146,      # критический порог для E91 (14.6%)
        key_length: int = 100,
        eve_enabled: bool = False,
        eve_intercept_rate: float = 0.2,
    ):
        self.distance_km = distance_km
        self.p_src = p_src
        self.num_pump_pulses = num_pump_pulses
        self.base_qber = base_qber
        self.qber_threshold = qber_threshold
        self.key_length = key_length
        self.eve_enabled = eve_enabled
        self.eve_intercept_rate = eve_intercept_rate

        # Потери на половине пути (симметричное расположение источника)
        self.eta_half = 10 ** (-attenuation_db_km * (distance_km / 2) / 10)
        self.pair_arrival = self.eta_half ** 2

        # Углы (в радианах) — оптимальные для демонстрации нарушения CHSH
        self.alice_angles = [0.0, math.pi/8, math.pi/4]          # 0°, 22.5°, 45°
        self.bob_angles   = [math.pi/8, math.pi/4, 3*math.pi/8]  # 22.5°, 45°, 67.5°
        self.A1, self.A2, self.A3 = 0, 1, 2
        self.B1, self.B2, self.B3 = 0, 1, 2

        # Хранилище данных
        self.generated_pairs = 0
        self.alice_choice = []      # индекс базы Алисы для каждой пары
        self.bob_choice   = []      # индекс базы Боба
        self.alice_res    = []      # результат Алисы (0/1)
        self.bob_res      = []      # результат Боба (0/1)
        self.sifted_a = []
        self.sifted_b = []
        self.final_key = []
        self.qber = 0.0
        self.bell_result = None
        self.eve_stats = {'intercepted': 0, 'total': 0}

    def _prob_same(self, theta_a: float, theta_b: float) -> float:
        """Вероятность получить одинаковые результаты (оба 0 или оба 1) для |Φ⁺⟩."""
        return math.cos(theta_a - theta_b) ** 2

    def generate_pair_results(self, theta_a: float, theta_b: float) -> Tuple[int, int]:
        """
        Генерирует результаты Алисы и Боба для данной пары углов.
        Возвращает (res_a, res_b), где 0/1.
        """
        prob_same = self._prob_same(theta_a, theta_b)
        # Результаты Алисы всегда случайны с равной вероятностью 0/1
        res_a = random.randint(0, 1)
        # Результат Боба: с вероятностью prob_same равен res_a, иначе противоположен
        if random.random() < prob_same:
            res_b = res_a
        else:
            res_b = 1 - res_a
        return res_a, res_b

    def run(self) -> dict:
        """Запуск протокола."""
        self.generated_pairs = 0
        self.alice_choice = []
        self.bob_choice = []
        self.alice_res = []
        self.bob_res = []
        self.eve_stats = {'intercepted': 0, 'total': 0}

        # Генерация пар
        for _ in range(self.num_pump_pulses):
            if random.random() >= self.p_src:
                continue      # нет пары
            if random.random() >= self.pair_arrival:
                continue      # пара потеряна в канале
            self.generated_pairs += 1

            # Алиса и Боб независимо выбирают базы
            a_idx = random.randint(0, 2)
            b_idx = random.randint(0, 2)
            theta_a = self.alice_angles[a_idx]
            theta_b = self.bob_angles[b_idx]

            # Генерируем идеальные результаты
            res_a, res_b = self.generate_pair_results(theta_a, theta_b)

            # Упрощённая модель атаки Евы (intercept‑resend)
            # С вероятностью eve_intercept_rate результат Боба заменяется случайным,
            # что разрушает корреляцию.
            if self.eve_enabled and random.random() < self.eve_intercept_rate:
                res_b = random.randint(0, 1)
                self.eve_stats['intercepted'] += 1
            self.eve_stats['total'] += 1

            # Сохраняем
            self.alice_choice.append(a_idx)
            self.bob_choice.append(b_idx)
            self.alice_res.append(res_a)
            self.bob_res.append(res_b)

        # Просеивание – оставляем только совпадающие базы 22.5°/22.5° и 45°/45°
        self.sifted_a = []
        self.sifted_b = []
        for i in range(len(self.alice_res)):
            a_idx = self.alice_choice[i]
            b_idx = self.bob_choice[i]
            if (a_idx == 1 and b_idx == 0) or (a_idx == 2 and b_idx == 1):
                self.sifted_a.append(self.alice_res[i])
                self.sifted_b.append(self.bob_res[i])

        # Добавляем технический шум (base QBER) – переворот бита Боба с вероятностью base_qber
        for i in range(len(self.sifted_b)):
            if random.random() < self.base_qber:
                self.sifted_b[i] = 1 - self.sifted_b[i]

        # Оценка QBER: всегда считаем, если есть хотя бы один отсеянный бит
        if len(self.sifted_a) > 0:
            errors = sum(1 for a, b in zip(self.sifted_a, self.sifted_b) if a != b)
            self.qber = errors / len(self.sifted_a)
        else:
            self.qber = 1.0  # нет битов – считаем QBER максимальным

        # CHSH‑тест (используем все успешно измеренные пары)
        test_pairs = [(self.A1, self.B1), (self.A1, self.B3),
                      (self.A3, self.B1), (self.A3, self.B3)]
        corrs = {}
        valid_counts = {}
        for a_idx, b_idx in test_pairs:
            matches = 0
            total = 0
            for i in range(len(self.alice_res)):
                if self.alice_choice[i] == a_idx and self.bob_choice[i] == b_idx:
                    total += 1
                    if self.alice_res[i] == self.bob_res[i]:
                        matches += 1
            if total > 0:
                corr = 2 * (matches / total) - 1
            else:
                corr = 0.0
            corrs[(a_idx, b_idx)] = corr
            valid_counts[(a_idx, b_idx)] = total

        e11 = corrs.get((self.A1, self.B1), 0)
        e13 = corrs.get((self.A1, self.B3), 0)
        e31 = corrs.get((self.A3, self.B1), 0)
        e33 = corrs.get((self.A3, self.B3), 0)
        s = e11 - e13 + e31 + e33
        total_valid = sum(valid_counts.values())

        # Нарушение Белла: просто S > 2 (без минимального количества пар для учебных целей)
        bell_violated = abs(s) > 2.0

        self.bell_result = BellTestResult(
            s_value=s,
            is_violated=bell_violated,
            correlations=corrs,
            valid_pairs=total_valid
        )

        # Безопасность: необходимо выполнение обоих условий
        if len(self.sifted_a) > 0:
            secure = (abs(s) > 2.0) and (self.qber < self.qber_threshold)
        else:
            secure = False  # нет битов для ключа

        # Формирование ключа только при соблюдении безопасности
        if secure:
            self.final_key = self.sifted_a[:self.key_length]
        else:
            self.final_key = []  # ключ отбрасывается

        return {
            "protocol": "E91",
            "distance_km": self.distance_km,
            "num_pump_pulses": self.num_pump_pulses,
            "p_src": self.p_src,
            "generated_pairs": self.generated_pairs,
            "eta_half": self.eta_half,
            "pair_arrival_prob": self.pair_arrival,
            "arrived_pairs": len(self.alice_res),
            "sifted_key_bits": len(self.sifted_a),
            "qber": self.qber,
            "s_value": s,
            "bell_violated": bell_violated,
            "valid_pairs_chsh": total_valid,
            "is_secure": secure,
            "final_key_bits": len(self.final_key),
            "eve_intercepted_fraction": self.eve_stats['intercepted'] / max(1, self.eve_stats['total']),
        }


def run_e91_simulation(
    eve_enabled=False,
    eve_rate=0.2,
    distances=[50],
    p_src=0.0065,
    num_pump_pulses=100000,
):
    """Запуск симуляции для списка расстояний."""
    for d in distances:
        e91 = E91Protocol(
            distance_km=d,
            p_src=p_src,
            num_pump_pulses=num_pump_pulses,
            base_qber=0.05,
            qber_threshold=0.146,
            key_length=100,
            eve_enabled=eve_enabled,
            eve_intercept_rate=eve_rate,
        )
        m = e91.run()
        flag = f"Eve{int(eve_rate*100)}" if eve_enabled else "noEve"
        # Вывод только ключевых параметров (без secure)
        print(f"E91: L={d:3d} km, p_src={p_src:.4f}, {flag} -> "
              f"recv={m['arrived_pairs']:4d}, sift={m['sifted_key_bits']:3d}, "
              f"QBER={m['qber']*100:5.1f}%, S={m['s_value']:6.3f}, Bell={m['bell_violated']}")


if __name__ == "__main__":

    print("=== E91 without Eve (оптимальные углы) ===")
    run_e91_simulation(eve_enabled=False)

    print("\n=== E91 with Eve (20% intercept rate) ===")
    run_e91_simulation(eve_enabled=True, eve_rate=0.2)