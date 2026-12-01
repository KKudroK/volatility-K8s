"""Public entry point for Kubernetes workload evidence."""

import logging

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.symbols import linux
from volatility3.framework.symbols.linux import network as linux_network
from volatility3.framework.symbols.linux.utilities import modules
from volatility3.plugins.linux import mountinfo, pslist
from volatility3.plugins.linux.volatility_k8s import output, workload_index
from volatility3.plugins.linux.volatility_k8s.analysis import (
    access,
    artifacts,
    communication,
    dns_report,
    execution,
    inspection,
    isolation,
    network,
    process_tree,
    recovery,
    security,
    storage,
    topology,
    traffic,
    volumes,
    workloads,
)
from volatility3.plugins.linux.volatility_k8s.kernel import (
    lsm,
    mounts,
    namespaces,
    vfs,
)


# Each switch selects an existing evidence category. With no switches the
# full report also retains the per-task attribution and FD diagnostics.
FEATURES = {
    "get_pods": (
        "workload_attribution",
        "List Pod processes with Pod UID, namespace, Pod name, container ID, host PID and comm",
    ),
    "describe_pods": (
        "pod_details",
        "Inspect Pod configuration, containers, status and events",
    ),
    "container_process_tree": (
        "process_lineage",
        "Show each Pod's per-container process tree, executable paths, commands and UTC start times",
    ),
    "pod_isolation": (
        "namespace_isolation",
        "Show each Pod's Linux namespace IDs and sharing across containers, Pods and the host",
    ),
    "effective_security_context": (
        "process_security_context",
        "Show Kubernetes, OCI and observed kernel security values by container and PID",
    ),
    "pod_volumes": (
        "volume_mapping",
        "Inspect Pod volume sources, container mounts, PVC/PV bindings and host storage paths",
    ),
    "pod_file_access": (
        "storage_access",
        "Inspect container mounts, host filesystem exposure, open files and shared storage",
    ),
    "recover_pod_files": (
        "file_recovery",
        "Inspect ephemeral storage and OverlayFS layers, and export recoverable file artifacts",
    ),
    "pod_network": (
        "pod_network_topology",
        "Inspect Pod sandboxes, network namespaces, interfaces, peers and routing",
    ),
    "pod_sockets": (
        "socket_connections",
        "Inspect Pod sockets, listening ports, communication peers and UNIX socket paths",
    ),
    "service_dns": (
        "dns_service_discovery",
        "Inspect DNS components, Pod resolvers, resident records and Service discovery",
    ),
    "service_backends": (
        "service_traffic_path",
        "Inspect Service exposure, backend candidates and observed traffic paths",
    ),
}
ALL_ITEMS = frozenset(item for item, _ in FEATURES.values())
FD_ITEMS = {"socket_connections", "storage_access"}
STORAGE_ITEMS = {"volume_mapping", "storage_access", "file_recovery"}
REPORT_TITLES = {
    "process_security_context": "Security Context",
    "pod_details": "Pod Inspection",
    "process_lineage": "Process Execution",
    "namespace_isolation": "Namespace Isolation",
    "volume_mapping": "Volume Inspection",
    "storage_access": "Storage Access",
    "file_recovery": "Ephemeral Storage and Artifacts",
    "pod_network_topology": "Pod Network Topology",
    "socket_connections": "Pod Communication",
    "dns_service_discovery": "DNS and Service Discovery",
    "service_traffic_path": "Service and Traffic Path",
}


class VolatilityK8s(interfaces.plugins.PluginInterface):
    """Recover Kubernetes workload evidence. Choose one feature flag or omit flags for the full report."""

    _required_framework_version = (2, 13, 0)
    _version = (0, 17, 0)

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
                description="Select a full Pod UID, or an exact Pod name with --describe-pods alone",
                optional=True,
            ),
            *(
                requirements.BooleanRequirement(
                    name=flag, description=description, optional=True, default=False
                )
                for flag, (_, description) in FEATURES.items()
            ),
        ]

    def _rows(self, items=ALL_ITEMS):
        kernel = self.context.modules[self.config["kernel"]]
        tasks = pslist.PsList.list_tasks(self.context, self.config["kernel"])
        index = workload_index.build(self.context, tasks)
        full = items == ALL_ITEMS
        single = next(iter(items)) if len(items) == 1 else None
        security_modules = (
            lsm.SecurityModules(kernel) if "process_security_context" in items else None
        )
        files = None
        fd_items = items & FD_ITEMS
        if items & (
            FD_ITEMS
            | {"file_recovery", "dns_service_discovery", "service_traffic_path"}
        ):
            fd_cache = {}
            files = {
                address: vfs.collect(
                    self.context, kernel.symbol_table_name, record.task, fd_cache
                )
                for address, record in index.items()
            }
        for address, record in index.items():
            if full:
                yield from workloads.rows(record)
            if "process_lineage" in items and single != "process_lineage":
                yield from execution.lineage(self.context, record)
            if fd_items and single not in ("storage_access", network.SOCKETS):
                yield from execution.fd_rows(
                    record, files[address], None if full else fd_items
                )
        if "namespace_isolation" in items and single != "namespace_isolation":
            yield from namespaces.rows(kernel, index)
        if items == {"process_lineage", "namespace_isolation"}:
            return

        catalog = mounts.Catalog(self.context, kernel, index)
        inputs = workloads.MetadataInputs.for_items(items)
        metadata = workloads.collect_metadata(
            self.context,
            kernel,
            index,
            catalog.metadata_files(inputs.matches_file),
            inputs=inputs,
        )
        if single == "process_security_context":
            yield from security.reports(
                security_modules, index, metadata, self.config.get("pod")
            )
            return
        if single == "namespace_isolation":
            yield from isolation.reports(
                kernel, index, metadata, self.config.get("pod")
            )
            return
        if single == "process_lineage":
            yield from process_tree.reports(
                self.context, index, metadata, self.config.get("pod")
            )
            return
        if items == {"pod_details"}:
            yield from inspection.reports(metadata, index, self.config.get("pod"))
            return
        if items == {"workload_attribution"}:
            yield from metadata.pod_process_rows(index, self.config.get("pod"))
            return
        if "workload_attribution" in items:
            yield from metadata.pod_rows(index, inputs.pod_list)
        if "pod_details" in items:
            yield from metadata.rows(
                index, None if full else items, include_security=False
            )
        if security_modules:
            yield from security.rows(
                security_modules, index, metadata, self.config.get("pod")
            )
        if single == network.TOPOLOGY:
            yield from topology.reports(
                self.context, kernel, index, metadata, self.config.get("pod")
            )
            return
        if single == network.SOCKETS:
            yield from communication.reports(
                self.context, kernel, index, files, metadata, self.config.get("pod")
            )
            return
        if single == "dns_service_discovery":
            yield from dns_report.reports(
                self.context,
                kernel,
                index,
                files,
                catalog,
                metadata,
                self.config.get("pod"),
            )
            return
        if single == "service_traffic_path":
            yield from traffic.reports(
                self.context,
                kernel,
                index,
                files,
                catalog,
                metadata,
                self.config.get("pod"),
            )
            return
        if items & network.ITEMS:
            yield from network.rows(
                self.context,
                kernel,
                index,
                files,
                metadata,
                items,
                dns_components=dns_report.component_rows,
            )
        if single == "storage_access":
            observed = storage.Observations(
                index, catalog, metadata, files, access_report=True
            )
            yield from access.reports(metadata, index, observed, self.config.get("pod"))
            return
        if items & STORAGE_ITEMS:
            storage_files = (
                files if items & {"storage_access", "file_recovery"} else None
            )
            observed = storage.Observations(index, catalog, metadata, storage_files)
            if single == "file_recovery":
                yield from artifacts.reports(
                    kernel,
                    index,
                    catalog,
                    metadata,
                    observed,
                    self.config.get("pod"),
                    self.open,
                )
                return
            if single == "volume_mapping":
                yield from volumes.reports(
                    metadata, index, observed, self.config.get("pod")
                )
                return
            if items & {"volume_mapping", "storage_access"}:
                yield from observed.rows(index, catalog, items)
            if "file_recovery" in items:
                yield from recovery.rows(
                    kernel, index, catalog, observed, self.config.get("pod"), self.open
                )

    def run(self) -> renderers.TreeGrid:
        items = {item for flag, (item, _) in FEATURES.items() if self.config.get(flag)}
        if len(items) > 1:
            message = "Select only one feature option, or omit feature options for the full report."
            logging.getLogger(__name__).error(message)
            raise exceptions.PluginRequirementException(message)
        pod = self.config.get("pod")
        if items == {"workload_attribution"}:
            return output.pod_grid(self._rows(items))
        if len(items) == 1 and (column := REPORT_TITLES.get(next(iter(items)))):
            return renderers.TreeGrid(
                [(column, str)],
                ((0, (report,)) for report in self._rows(items)),
            )
        return output.tree_grid(self._rows(items or ALL_ITEMS), pod)
