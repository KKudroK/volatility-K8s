"""Public entry point for Kubernetes workload evidence."""

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.plugins.linux import pslist
from volatility3.plugins.linux.volatility_k8s import output


class VolatilityK8s(interfaces.plugins.PluginInterface):
    """Reports Kubernetes workload evidence recovered from Linux node memory."""

    _required_framework_version = (2, 13, 0)
    _version = (0, 1, 0)

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(name="kernel", description="Linux kernel"),
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(4, 0, 0)
            ),
            requirements.StringRequirement(
                name="pod",
                description="Show evidence for this full Pod UID",
                optional=True,
            ),
        ]

    def run(self) -> renderers.TreeGrid:
        # Evidence producers are connected as each analysis is implemented.
        return output.tree_grid((), self.config.get("pod"))
