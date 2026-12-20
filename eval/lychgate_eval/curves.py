from collections import defaultdict


class Curves:
    """Per-entity monotone step curves of the running-max score: (time, score) increments."""

    def __init__(self):
        self.best = {}
        self.steps = defaultdict(list)

    def observe(self, key, t, score):
        if score > self.best.get(key, 0.0):
            self.best[key] = score
            self.steps[key].append((t, score))
