"""Public entry point for Kubernetes workload evidence."""

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.symbols import linux
from volatility3.framework.symbols.linux import network as linux_network
from volatility3.framework.symbols.linux.utilities import modules
from volatility3.plugins.linux import mountinfo, pslist
from volatility3.plugins.linux.volatility_k8s import output, workload_index
from volatility3.plugins.linux.volatility_k8s.analysis import (
    execution,
    network,
    recovery,
    storage,
    workloads,
)
from volatility3.plugins.linux.volatility_k8s.kernel import (
    credentials,
    mounts,
    namespaces,
    vfs,
)


class VolatilityK8s(interfaces.plugins.PluginInterface):
    """Reports Kubernetes workload evidence recovered from Linux node memory."""

    _required_framework_version = (2, 13, 0)
    _version = (0, 3, 0)

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(name="kernel", description="Linux kernel"),
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(4, 0, 0)
            ),
            requirements.VersionRequirement(
                name="linuxutils", component=linux.LinuxUtilities, version=(2, 4, 0)
            ),
            requirements.VersionRequirement(
                name="mountinfo", component=mountinfo.MountInfo, version=(1, 2, 4)
            ),
            requirements.VersionRequirement(
                name="network_symbols",
                component=linux_network.NetSymbols,
                version=(1, 0, 0),
            ),
            requirements.VersionRequirement(
                name="linux_modules", component=modules.Modules, version=(3, 0, 0)
            ),
            requirements.StringRequirement(
                name="pod",
                description="Show evidence for this full Pod UID",
                optional=True,
            ),
        ]

    def _rows(self):
        kernel = self.context.modules[self.config["kernel"]]
        tasks = pslist.PsList.list_tasks(self.context, self.config["kernel"])
        index = workload_index.build(self.context, tasks)
        fd_cache = {}
        files = {
            address: vfs.collect(
                self.context, kernel.symbol_table_name, record.task, fd_cache
            )
            for address, record in index.items()
        }
        for address, record in index.items():
            yield from workloads.rows(record)
            yield from execution.lineage(self.context, record)
            yield from execution.fd_rows(record, files[address])
            yield from credentials.rows(record)
        yield from namespaces.rows(kernel, index)
        catalog = mounts.Catalog(self.context, kernel, index)
        metadata = workloads.collect_metadata(
            self.context,
            kernel,
            index,
            catalog.metadata_files(workloads.is_metadata_path),
        )
        yield from metadata.rows(index)
        yield from network.rows(self.context, kernel, index, files, metadata)
        observed = storage.Observations(index, catalog, metadata, files)
        yield from observed.rows(index, catalog)
        yield from recovery.rows(
            kernel, index, catalog, observed, self.config.get("pod"), self.open
        )

    def run(self) -> renderers.TreeGrid:
        return output.tree_grid(self._rows(), self.config.get("pod"))
