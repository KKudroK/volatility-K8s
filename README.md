<p align="center">
  <img src="docs/images/volatility-k8s.png" width="240" alt="volatility-k8s logo">
</p>

# volatility-k8s

**English** · [한국어](README.ko.md)

`volatility-k8s` is a **Volatility 3 plugin for investigating Kubernetes workloads from a Linux node memory dump**. It maps host processes to their containers and Pods so you can trace an open file or socket back to the workload that owns it. You can also inspect process trees and the privileges each process had at capture time. Analysis runs offline using the dump and a Volatility symbol file (ISF) that matches the captured kernel build.

## Motivation

In Kubernetes, a container can restart, and a replacement Pod can be scheduled on a different node. By the time an investigator queries the Kubernetes API, it may describe the replacement Pod, or the cluster may be unreachable. A node memory dump captured during the incident can preserve details that logs and events missed, such as which process held a file open or was listening on a socket.

Volatility 3 ships with Linux plugins such as `linux.pslist`, `linux.lsof`, and `linux.sockstat` for examining processes, open files, and sockets. Release 2.28.2 has no built-in memory analysis plugin that attributes this evidence to Kubernetes workloads. An investigator who finds the host PID of a process holding a listening socket still has to determine which container and Pod that process belonged to. [Volatility 3 built-in Linux plugins](https://volatility3.readthedocs.io/en/stable/volatility3.plugins.linux.html)

We built `volatility-k8s` to answer that question by tracing **process → container → Pod** ownership. It reads the container ID and Pod UID from the process's cgroup path and uses those identifiers to associate files and sockets with the workload that held them at capture time. Investigators can follow those relationships offline, even after losing access to the cluster.

## Contribution

**Even after a cluster shuts down or its Kubernetes API becomes unreachable, investigators can use a Linux node memory dump to examine Pod activity on that node at the time of capture.** `volatility-k8s` links kernel objects and container runtime records in the dump so investigators can identify which container in which Pod held a file open and which backend received a connection initiated by that Pod.

## Why this work deserves to win

**Once a Pod is gone, how can investigators establish what happened while it was running?** Two talks at KubeCon events in 2026 took up this question. At KubeCon Japan in July, Jie Wu and Pulkit Garg showed how to capture system calls and preserve container state with checkpoints for later examination. At Open Source SecurityCon, held alongside KubeCon North America in November, Maxime Coquerel examined how to collect container and node evidence and preserve its integrity as workloads and logs disappear. [Container Forensics for Kubernetes](https://www.youtube.com/watch?v=afMinubkPF8) · [Sherlock Pods](https://www.youtube.com/watch?v=rziur74SMZY)

`volatility-k8s` gives the Volatility community a way to investigate that question directly. Using the submission's node memory dump, researchers can reproduce a finding about which container held a file open, then compare it with sockets and connections attributed to the same Pod. A researcher who identifies a new memory artifact can use the same dump and Pod UID to test how reliably their method attributes it to a workload. We believe this work deserves recognition because it gives investigators a tool they can use today and gives other researchers a reproducible starting point for extending Kubernetes memory forensics.

## Features

### Workload identification

| Kubernetes context | Feature | What you can recover |
| --- | --- | --- |
| A node runs multiple Pods, and Pods in different namespaces can have the same name. | `--get-pods` maps each observed host process to its Pod and container. | One row per process with the Pod UID, namespace, Pod name, full container ID, host PID, and process name (`comm`). |
| A container can restart under a new container ID while its Pod keeps the same UID. | `--describe-pods` brings together the Pod configuration and records from current and previous container runs. | Pod labels and annotations, container names and images, current and previous states, the Pod's Ready condition, and events retained in memory. |

### Processes and security

| Kubernetes context | Feature | What you can recover |
| --- | --- | --- |
| An application and its sidecar can run in the same Pod, and processes in either container can spawn children. | `--container-process-tree` reconstructs parent and child relationships within each container. | Host PID, parent PID, executable path, command line, and start time in UTC. |
| Containers in a Pod normally share a network namespace. With `hostNetwork` or `hostPID`, they can also share the corresponding namespace with the host. | `--pod-isolation` compares Linux namespace IDs across containers, Pods, and the host. | Network, PID, and mount namespace IDs, among others, alongside any Pod namespace-sharing settings recovered from memory. |
| Kubernetes security settings can apply to a Pod or a container. Linux enforces credentials and privileges on individual processes. | `--effective-security-context` compares the Kubernetes security context, OCI runtime configuration, and kernel state. | Per-PID UID, GID, capabilities, seccomp, and NoNewPrivs, alongside the recovered settings. |

### Files and storage

| Kubernetes context | Feature | What you can recover |
| --- | --- | --- |
| A path inside a container can be backed by an ephemeral volume, a persistent volume, or a directory on the node. | `--pod-volumes` traces a container mount to its Pod volume and storage source. | Volume type, source, mount path, and read-only status. Where the records survive, it also shows the host path and the binding between a PersistentVolumeClaim (PVC) and a PersistentVolume (PV). |
| Two Pods can mount the same volume while their processes open different files on it. | `--pod-file-access` follows open file descriptors (FDs) to their mounts and inodes. | Files open at capture time, the PID and FD of each holder, processes that had the same file open, and host paths exposed inside a container. |
| A Pod can use a memory-backed volume, and a container can write changes to an OverlayFS layer. | `--recover-pod-files` examines files on tmpfs and OverlayFS, among other sources, and exports the bytes retained in node memory. | Recovered, missing, and unverified byte ranges for each file, plus a SHA-256 hash for a fully recovered file. |

### Networking and Services

| Kubernetes context | Feature | What you can recover |
| --- | --- | --- |
| A Pod can have its own network interfaces or share the node's network namespace through `hostNetwork`. | `--pod-network` traces the Pod sandbox to its network namespace and interfaces. | Interface IP and MAC addresses, routes, and any veth pairs that can be linked across the Pod and host. |
| An application and its sidecar can share a Pod IP while their processes own different sockets. | `--pod-sockets` identifies the process and container that hold each socket. | Owner PID and FD, listening ports, connection state, local and remote endpoints, or a UNIX socket path. |
| Kubernetes gives Services DNS names. The same short name can resolve to different Services in different namespaces. | `--service-dns` recovers DNS responses and matches them against Service records. | Query names, response records, TTLs, and the associated Service names, namespaces, and addresses. The report distinguishes observed responses from names inferred from configuration. |
| A Service virtual IP can distribute connections across several backends. The destination IP and port can change as a connection is forwarded. | `--service-backends` identifies candidates from EndpointSlices and matches sockets against connection tracking (conntrack) entries. | Backend candidates and destination translations from the original and reply tuples. When a translated connection can be tied to the Service, the report shows the selected backend IP and port. |

## Compatibility

We analyzed memory dumps from **19 OS releases** across **7 Linux distributions**. We verified process-to-Pod attribution on **24 combinations of OS release and kernel build**.

| Distribution | OS version | Linux kernel version |
| --- | --- | --- |
| Ubuntu | 20.04–26.04 | 5.4–7.0 |
| Rocky Linux | 8.10–10.3 | 4.18–6.12 |
| Debian | 10–13 | 4.19–6.12 |
| Fedora Cloud | 43–45 | 6.17–7.2 |
| openSUSE Leap | 15.6–16.0 | 6.4–6.12 |
| AlmaLinux | 8.10 | 4.18 |
| Amazon Linux | 2023.12.20261118 | 6.18 |

- **Analysis tools** — `volatility-k8s` 0.17.0 and Volatility 3 version 2.28.2
- **Memory dump** — A LiME dump captured with AVML on a Linux amd64 node
- **Symbol file** — An ISF matching the kernel build running on the node at capture time

## Usage

### 1. Install and check the plugin

Create a Python 3.12 virtual environment and install Volatility 3 version 2.28.2, the version tested with this project.

```sh
git clone https://github.com/KKudroK/volatility-K8s.git volatility-k8s
cd volatility-k8s
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install "volatility3==2.28.2"
```

From the repository root, point Volatility at the plugin directory with `-p ./plugins`. The help output lists all 12 feature flags, including `--get-pods`, along with the `--pod` filter. You can run this check before supplying a dump.

```sh
vol -p ./plugins volatility-k8s --help
```

### 2. Run an analysis

Replace the example paths below with the path to your memory dump (`-f`) and the symbol directory for the matching kernel build (`-s`). If the symbol file is in `./dump/isf/linux/`, set `ISF` to `./dump/isf`.

```sh
DUMP=./dump/example.lime
ISF=./dump/isf
```

Place **one feature flag** after the plugin name. For example, the first command shows which Pod owns each process. The second shows sockets and their owners, grouped by Pod.

```sh
vol --offline -p ./plugins -s "$ISF" -f "$DUMP" volatility-k8s --get-pods
vol --offline -p ./plugins -s "$ISF" -f "$DUMP" volatility-k8s --pod-sockets
```

To run all 12 features, omit the feature flag. Both a full run and `--recover-pod-files` can export recovered files. Use `-o` **before the plugin name** to choose the output directory.

```sh
mkdir -p ./output/recovered
vol --offline -p ./plugins -s "$ISF" -f "$DUMP" -o ./output/recovered volatility-k8s
```

### 3. Select a Pod

By default, the plugin analyzes all Pods it can identify in the dump. The example below shows the process tree for `example-pod` in the `example-namespace` namespace. To select a Pod from your dump, replace the example `POD_UID` with its **full UID from the `POD-UID` column** in the `--get-pods` output.

```sh
POD_UID=12345678-1234-4abc-8def-1234567890ab
vol --offline -p ./plugins -s "$ISF" -f "$DUMP" volatility-k8s --container-process-tree --pod "$POD_UID"
```

When `--describe-pods` is the selected feature, `--pod` also accepts an exact Pod name. If that name appears in several namespaces, the report includes every matching Pod. Use the full UID to select a single match.

```sh
vol --offline -p ./plugins -s "$ISF" -f "$DUMP" volatility-k8s --describe-pods --pod example-pod
```
