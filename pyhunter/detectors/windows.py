"""Fenêtre glissante générique : trouve les « épisodes » où une métrique dépasse le seuil."""
from __future__ import annotations

from collections import Counter
from typing import Callable, Sequence


def find_episodes(events: Sequence, fenetre: int, atteint: Callable[[int], bool],
                  key_fn: Callable[[int, object], object]) -> list[tuple[int, int]]:
    """events triés par ts. La métrique = nombre de clés distinctes (key_fn) dans la fenêtre.

    Les fenêtres déclenchantes qui se chevauchent sont fusionnées en un seul épisode
    (start_idx, end_idx) afin de ne produire qu'une alerte par attaque.
    """
    episodes: list[list[int]] = []
    counter: Counter = Counter()
    left = 0
    for i, ev in enumerate(events):
        counter[key_fn(i, ev)] += 1
        while ev.ts - events[left].ts > fenetre:
            k = key_fn(left, events[left])
            counter[k] -= 1
            if counter[k] == 0:
                del counter[k]
            left += 1
        if atteint(len(counter)):
            if episodes and left <= episodes[-1][1]:
                episodes[-1][1] = i
            else:
                episodes.append([left, i])
    return [(a, b) for a, b in episodes]
