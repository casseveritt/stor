#!/usr/bin/env python3
"""Monte Carlo check of the detection-probability figures in
reciprocal-storage.md: "About 29 challenges give a 95% chance of detecting
a node that lost 10% of a fragment. Detecting a 1% loss takes about 300."

Simulates an atom set of a given size with a given lost fraction, issues K
independent random single-chunk challenges (one random atom, one random
chunk within it, matching the real protocol's unit), and checks whether at
least one challenge lands on a lost atom. Repeats many trials to estimate
detection probability empirically, not just from the closed-form formula.
"""
import random

N_ATOMS = 2000
N_TRIALS = 20000


def empirical_detection_prob(loss_fraction, k_challenges, n_atoms=N_ATOMS, n_trials=N_TRIALS):
    n_lost = round(n_atoms * loss_fraction)
    detections = 0
    for _ in range(n_trials):
        lost = set(random.sample(range(n_atoms), n_lost))
        challenged_atoms = (random.randrange(n_atoms) for _ in range(k_challenges))
        if any(a in lost for a in challenged_atoms):
            detections += 1
    return detections / n_trials


def closed_form(loss_fraction, k_challenges):
    return 1 - (1 - loss_fraction) ** k_challenges


def find_k_for_95(loss_fraction):
    k = 1
    while closed_form(loss_fraction, k) < 0.95:
        k += 1
    return k


if __name__ == "__main__":
    random.seed(0)
    for loss_fraction, label in [(0.01, "1%"), (0.10, "10%"), (0.50, "50%")]:
        k95 = find_k_for_95(loss_fraction)
        empirical = empirical_detection_prob(loss_fraction, k95)
        closed = closed_form(loss_fraction, k95)
        print(f"loss={label:>4}  k={k95:4d}  closed-form P(detect)={closed:.3f}  "
              f"empirical P(detect) over {N_TRIALS} trials={empirical:.3f}")
