# radr-sensor-capture-ci

Public Apache-2.0 CI verification repository for the standalone Linux eBPF CO-RE telemetry collector (`sensor/`).

Scope:
- Compiles the Linux eBPF CO-RE sensor (`sensor/ebpf/radr_sensor.bpf.c`) and userspace ringbuf JSONL emitter (`sensor/radr_reader.c`) on Ubuntu 24.04 x86_64 and arm64 runners.
- Verifies BTF availability, eBPF load/attach behavior, content-free event emission, ring-buffer drop counts, and 10 ms periodic wake-up jitter.
- Contains only the standalone Apache-2.0 eBPF telemetry collector and generic CI verification workflows.
