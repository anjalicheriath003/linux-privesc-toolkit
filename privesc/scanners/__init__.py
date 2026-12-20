"""Scanner registry. Each scanner has a .name and a .scan(ctx) method."""

from .suid import SuidScanner
from .permissions import PermissionsScanner
from .services import ServicesScanner
from .cron import CronScanner
from .kernel import KernelScanner

# The five privilege-escalation scanners, in workflow order.
ALL_SCANNERS = [
    SuidScanner(),
    PermissionsScanner(),
    ServicesScanner(),
    CronScanner(),
    KernelScanner(),
]
