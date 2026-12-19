"""v0.9.4 RAM-consensus probe with list-root provenance attestation."""

from threadpool_inspector_v09.volatility3_plugins.adaptive_probe_v093 import (
    ThreadPoolAdaptiveProbeV093,
)
from threadpool_inspector_v09.volatility3_plugins.pool_root_attestation_v094 import (
    PoolRootAttestationV094Mixin,
)


class ThreadPoolAdaptiveProbeV094(
    PoolRootAttestationV094Mixin, ThreadPoolAdaptiveProbeV093
):
    """Preserves alternate-root objects while removing unproved list labels."""

    _version = (0, 9, 4)
