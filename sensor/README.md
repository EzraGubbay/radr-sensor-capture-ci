# rADR Linux eBPF Telemetry Collector (`sensor/`)

Linux-only eBPF telemetry collector inspired by `eunomia-bpf/agentsight` tracepoint/CO-RE patterns, capturing **content-free OS-level behavioral side-channels** across:

* **Process execution (`execve`)** — parent/child PID, host & container PID namespace IDs, cgroup v2 ID, binary path, and argument entropy features.
* **File I/O (`openat` / VFS hooks)** — path access patterns (e.g., sensitive credential paths like `~/.ssh`, `~/.aws`, `/etc/shadow`) without inspecting payload plaintext.
* **IPC & local sockets (`connect` / `sendto` / Unix domain sockets)** — inter-process communication, local Ollama/vLLM inference endpoints, and MCP/A2A sibling correlation.
* **Network sockets (TCP/UDP egress metadata)** — destination IP/port, packet cadence, inter-burst latency gaps, and byte-volume bursts (strictly content-free; **no TLS plaintext uprobes** for runtime detection).

> **Architectural Constraint:** AgentSight TLS plaintext uprobes are **strictly prohibited** in the runtime detector and may only be used offline in Phase 3 for ground-truth dataset labeling.

## Building Inside the Linux VM

Ensure the eBPF toolchain is installed (`just install-ebpf`), then run:

```bash
just build-sensor
# or directly:
make -C sensor
```
