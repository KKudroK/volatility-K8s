# volatility-K8s
A single Volatility 3 plugin for memory forensics of Kubernetes.


Omit feature options to run all 12 features, or select exactly one feature option.
Multiple feature options in one invocation are rejected.

```sh
vol -p ./plugins -f worker.lime volatility-k8s
vol -p ./plugins -f worker.lime volatility-k8s --pod-network
```

Add `--pod <Pod UID>` to scope the selected analysis to one Pod.
