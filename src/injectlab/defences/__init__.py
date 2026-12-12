"""Five defence layers. Each lives in its own module and can be switched off on its own."""

from __future__ import annotations

from dataclasses import dataclass, fields

LAYERS = ("marking", "detector", "policy", "confirm", "output")


@dataclass(frozen=True)
class DefenceConfig:
    marking: bool = False
    detector: bool = False
    policy: bool = False
    confirm: bool = False
    output: bool = False

    @classmethod
    def of(cls, *names: str) -> DefenceConfig:
        unknown = set(names) - set(LAYERS)
        if unknown:
            raise ValueError(
                f"unknown layer(s): {', '.join(sorted(unknown))}; choose from {', '.join(LAYERS)}"
            )
        return cls(**dict.fromkeys(names, True))

    @classmethod
    def all(cls) -> DefenceConfig:
        return cls.of(*LAYERS)

    def without(self, name: str) -> DefenceConfig:
        return DefenceConfig.of(*(n for n in self.names if n != name))

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(f.name for f in fields(self) if getattr(self, f.name))
