# volatility-K8s
A single Volatility 3 plugin for memory forensics of Kubernetes.


Select exactly one of the 12 feature options for each invocation.
Omitting feature options or selecting multiple features is rejected.

```sh
vol -p ./plugins -f worker.lime volatility-k8s --get-pods
vol -p ./plugins -f worker.lime volatility-k8s --pod-network
```

Add `--pod <Pod UID>` to scope the selected analysis to one Pod.
