"""Dependency-free CACTUS-L logistic scorer for offline development sets."""

from __future__ import annotations

import math
import json
from collections.abc import Sequence
from pathlib import Path


class LogisticRanker:
    def __init__(self, feature_count: int, *, learning_rate: float = .1, epochs: int = 100) -> None:
        if feature_count <= 0 or learning_rate <= 0 or epochs <= 0:
            raise ValueError("invalid training configuration")
        self.weights = [0.0] * feature_count
        self.bias = 0.0
        self.learning_rate = learning_rate
        self.epochs = epochs

    def fit(self, features: Sequence[Sequence[float]], labels: Sequence[int]) -> None:
        if len(features) != len(labels) or not features:
            raise ValueError("features and labels must be non-empty and aligned")
        if any(len(row) != len(self.weights) for row in features):
            raise ValueError("feature width mismatch")
        for _ in range(self.epochs):
            for row, label in zip(features, labels):
                probability = self.predict_proba(row)
                error = float(label) - probability
                self.bias += self.learning_rate * error
                for index, value in enumerate(row):
                    self.weights[index] += self.learning_rate * error * value

    def predict_proba(self, features: Sequence[float]) -> float:
        if len(features) != len(self.weights):
            raise ValueError("feature width mismatch")
        score = self.bias + sum(weight * value for weight, value in zip(self.weights, features))
        score = max(-60.0, min(60.0, score))
        return 1.0 / (1.0 + math.exp(-score))

    def to_dict(self) -> dict[str, object]:
        """Return a canonical, reviewable model artifact payload."""
        return {"schema_version": "1.0", "algorithm": "logistic_ranker", "weights": list(self.weights), "bias": self.bias, "learning_rate": self.learning_rate, "epochs": self.epochs}

    @classmethod
    def from_dict(cls, payload: dict[str, object]) -> "LogisticRanker":
        if payload.get("schema_version") != "1.0" or payload.get("algorithm") != "logistic_ranker":
            raise ValueError("unsupported ranker artifact")
        weights = payload.get("weights")
        if not isinstance(weights, list) or not weights:
            raise ValueError("ranker artifact weights are required")
        ranker = cls(len(weights), learning_rate=float(payload.get("learning_rate", .1)), epochs=int(payload.get("epochs", 100)))
        if not all(isinstance(value, (int, float)) for value in weights) or not isinstance(payload.get("bias"), (int, float)):
            raise ValueError("ranker artifact contains non-numeric parameters")
        ranker.weights = [float(value) for value in weights]
        ranker.bias = float(payload["bias"])
        return ranker

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), sort_keys=True, indent=2) + "\n", encoding="utf-8", newline="\n")

    @classmethod
    def load(cls, path: Path) -> "LogisticRanker":
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8")))
