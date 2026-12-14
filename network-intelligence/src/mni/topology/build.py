"""Assembles the topology. Order matters: each layer uses the ones before it."""

from __future__ import annotations

from ..model.config import RouterConfig
from .layer2 import Layer2
from .layer3 import Layer3
from .model import Gap, Topology
from .zones import build_zones


def build_topology(config: RouterConfig) -> Topology:
    topology = Topology()
    if config.is_partial:
        topology.gaps.append(Gap("export", "Parts of the export could not be read; items may be missing."))
    for reference in config.unresolved:
        topology.gaps.append(Gap(reference.name, f"{reference.used_by} names an unknown interface.", reference.origin))
    build_zones(config, topology)
    Layer2(config, topology).build()
    Layer3(config, topology).build()
    return topology
