'''Top level module of this package'''
# Exceptions
from . import exceptions

# Classes
from .e7 import (
    DISC_ONT_ATTRS,
    ETH_SVC_ATTRS,
    ONT_CONFIG_ATTRS,
    ONT_STATE_ATTRS,
    E7Client,
    normalize_mac,
)

# Versions should comply with PEP 440:
# https://www.python.org/dev/peps/pep-0440/
__version__ = "0.3.1"

__all__ = [
    'DISC_ONT_ATTRS',
    'ETH_SVC_ATTRS',
    'ONT_CONFIG_ATTRS',
    'ONT_STATE_ATTRS',
    'E7Client',
    'exceptions',
    'normalize_mac',
]
