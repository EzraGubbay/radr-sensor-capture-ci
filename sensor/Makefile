# Build skeleton for rADR Linux eBPF sensor (C/libbpf CO-RE)
CC ?= cc
CLANG ?= clang
BPFTOOL ?= bpftool
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

BPF_SRC := ebpf/radr_sensor.bpf.c
BPF_OBJ := build/radr_sensor.bpf.o
READER_SRC := radr_reader.c
READER_BIN := build/radr_reader
VMLINUX := ebpf/vmlinux.h

.PHONY: all vmlinux clean

all: $(BPF_OBJ) $(READER_BIN)

$(VMLINUX):
	@if [ ! -f /sys/kernel/btf/vmlinux ]; then \
		echo "Error: /sys/kernel/btf/vmlinux not found. Run inside Linux VM with BTF enabled." >&2; \
		exit 1; \
	fi
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $(VMLINUX)

$(BPF_OBJ): $(BPF_SRC) ebpf/events.h $(VMLINUX)
	mkdir -p build
	$(CLANG) -O2 -g -Wall -Wextra -Werror -target bpf -D__TARGET_ARCH_$(ARCH) \
		-Iebpf -c $(BPF_SRC) -o $(BPF_OBJ)
	@echo "Built eBPF object: $(BPF_OBJ)"

$(READER_BIN): $(READER_SRC) ebpf/events.h
	mkdir -p build
	$(CC) -O2 -Wall -Wextra -Werror -Wshadow -Wformat=2 -I. $(READER_SRC) -o $(READER_BIN) -lbpf -lelf -lz
	@echo "Built userspace JSONL emitter: $(READER_BIN)"

clean:
	rm -rf build $(VMLINUX)
