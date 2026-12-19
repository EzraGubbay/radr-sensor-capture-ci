/* SPDX-License-Identifier: Apache-2.0 */
/*
 * rADR Linux eBPF Telemetry Collector (CO-RE / libbpf)
 *
 * Captures strictly content-free OS behavioral side-channels:
 *   - execve (filename + up to 5 argv tokens, controlling TTY & stdio pipe state)
 *   - file_open (openat path + open_flags)
 *   - file_rename (renameat2 destination path)
 *   - ipc_connect (AF_UNIX connect: Docker/Podman/SPIRE/Ollama sockets)
 *   - net_egress (AF_INET connect, UDP port 53 DNS, and TCP send byte counts)
 *   - net_ingress (AF_INET TCP receive byte counts for streaming cadence)
 *   - exit (sched_process_exit lifecycle + exit_code & exit_signal)
 *   - escape_syscall (setns, unshare, mount, pivot_root, ptrace, bpf)
 *   - priv_esc (kprobe/commit_creds non-root -> root transition)
 *   - access_denied (sys_exit_openat returning -EACCES / -EPERM)
 *   - ring-buffer drop counter (radr_stats[0])
 *
 * STRICT CONSTRAINT: Do NOT add TLS plaintext uprobes here. Runtime detection
 * in rADR is strictly content-free.
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "events.h"

#define AF_UNIX_VAL 1
#define AF_INET_VAL 2
#define DNS_PORT 53
#define SSH_PORT 22
#define S_IFMT_MASK 0170000U
#define S_IFIFO_VAL 0010000U
#define RADR_MAX_ARGV 5
#define RADR_ARG_CHUNK 48
#define EPERM_VAL 1
#define EACCES_VAL 13

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22); /* 4 MiB ring buffer */
} radr_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} radr_stats SEC(".maps");

static __always_inline void record_ringbuf_drop(void)
{
    __u32 key = 0;
    __u64 *drops = bpf_map_lookup_elem(&radr_stats, &key);
    if (drops)
        __sync_fetch_and_add(drops, 1);
}

static __always_inline struct radr_event *reserve_event(void)
{
    struct radr_event *e = bpf_ringbuf_reserve(&radr_events, sizeof(*e), 0);
    if (!e) {
        record_ringbuf_drop();
        return NULL;
    }
    __builtin_memset(e, 0, sizeof(*e));
    return e;
}

static __always_inline __u16 swap16(__u16 val)
{
    return (__u16)((val >> 8) | (val << 8));
}

static __always_inline void format_ipv4(char *dst, __u32 dst_sz, __u32 addr_be)
{
    __u64 args[4];
    args[0] = addr_be & 0xff;
    args[1] = (addr_be >> 8) & 0xff;
    args[2] = (addr_be >> 16) & 0xff;
    args[3] = (addr_be >> 24) & 0xff;
    bpf_snprintf(dst, dst_sz, "%u.%u.%u.%u", args, sizeof(args));
}

static __always_inline void fill_common_meta(struct radr_event *e, __u32 event_type)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    e->ts_ns = bpf_ktime_get_ns();
    e->cgroup_id = bpf_get_current_cgroup_id();
    e->pid = (__u32)pid_tgid;
    e->tgid = (__u32)(pid_tgid >> 32);
    e->uid = (__u32)bpf_get_current_uid_gid();
    e->ppid = BPF_CORE_READ(task, real_parent, tgid);
    e->pid_ns_inum = BPF_CORE_READ(task, nsproxy, pid_ns_for_children, ns.inum);

    /* Namespace-local PID (ns_pid) for Docker/Podman container correlation */
    struct pid *pid_struct = BPF_CORE_READ(task, thread_pid);
    if (pid_struct) {
        unsigned int level = BPF_CORE_READ(pid_struct, level);
        struct upid up = {};
        const char *base = (const char *)&pid_struct->numbers[0];
        if (bpf_probe_read_kernel(&up, sizeof(up), base + ((level & 7) * sizeof(struct upid))) == 0) {
            e->ns_pid = (__u32)up.nr;
        }
    }

    e->event_type = event_type;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
}

static __always_inline bool fd_is_pipe(struct file **fd_array, unsigned int fd_idx)
{
    struct file *f = NULL;
    if (bpf_probe_read_kernel(&f, sizeof(f), &fd_array[fd_idx]) != 0 || !f)
        return false;
    umode_t mode = BPF_CORE_READ(f, f_inode, i_mode);
    return (mode & S_IFMT_MASK) == S_IFIFO_VAL;
}

static __always_inline void fill_tty_and_pipe_state(struct radr_event *e)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    e->flags |= RADR_FLAG_HAS_TTY_INFO;

    struct tty_struct *tty = BPF_CORE_READ(task, signal, tty);
    if (tty != NULL)
        e->flags |= RADR_FLAG_HAS_TTY;

    struct fdtable *fdt = BPF_CORE_READ(task, files, fdt);
    if (!fdt)
        return;

    unsigned int max_fds = BPF_CORE_READ(fdt, max_fds);
    struct file **fd_array = BPF_CORE_READ(fdt, fd);
    if (!fd_array || max_fds <= 2)
        return;

    if (fd_is_pipe(fd_array, 1) || fd_is_pipe(fd_array, 2))
        e->flags |= RADR_FLAG_STDIO_PIPED;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int handle_execve(struct trace_event_raw_sys_enter *ctx)
{
    struct radr_event *e = reserve_event();
    if (!e)
        return 0;

    fill_common_meta(e, RADR_EVENT_EXECVE);
    fill_tty_and_pipe_state(e);

    const char *filename = (const char *)ctx->args[0];
    long n = bpf_probe_read_user_str(e->target, 64, filename);
    __u32 pos = 0;
    if (n > 1 && n < 64) {
        pos = (__u32)(n - 1);
    }

    /* Append up to 5 argv tokens for entropy, retry-loop, and package-install signals */
    const char *const *argv = (const char *const *)ctx->args[1];
    if (argv && pos > 0) {
#pragma unroll
        for (int i = 1; i <= RADR_MAX_ARGV; i++) {
            const char *arg = NULL;
            if (bpf_probe_read_user(&arg, sizeof(arg), &argv[i]) != 0 || !arg)
                break;
            __u32 off = pos;
            barrier_var(off);
            if (off >= RADR_PATH_LEN - RADR_ARG_CHUNK - 2)
                break;
            e->target[off] = ' ';
            __u32 arg_off = off + 1;
            barrier_var(arg_off);
            if (arg_off > RADR_PATH_LEN - RADR_ARG_CHUNK)
                break;
            long arg_n = bpf_probe_read_user_str(&e->target[arg_off], RADR_ARG_CHUNK, arg);
            if (arg_n <= 1)
                break;
            if (arg_n > RADR_ARG_CHUNK)
                arg_n = RADR_ARG_CHUNK;
            pos = arg_off + (__u32)(arg_n - 1);
        }
    }

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx)
{
    struct radr_event *e = reserve_event();
    if (!e)
        return 0;

    fill_common_meta(e, RADR_EVENT_FILE_OPEN);
    e->open_flags = (__u32)ctx->args[2];
    e->flags |= RADR_FLAG_HAS_OPEN_FLAGS;

    const char *filename = (const char *)ctx->args[1];
    bpf_probe_read_user_str(&e->target, sizeof(e->target), filename);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_renameat2")
int handle_renameat2(struct trace_event_raw_sys_enter *ctx)
{
    struct radr_event *e = reserve_event();
    if (!e)
        return 0;

    fill_common_meta(e, RADR_EVENT_FILE_RENAME);

    const char *newname = (const char *)ctx->args[3];
    bpf_probe_read_user_str(&e->target, sizeof(e->target), newname);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int handle_connect(struct trace_event_raw_sys_enter *ctx)
{
    const void *user_addr = (const void *)ctx->args[1];
    int addrlen = (int)ctx->args[2];
    if (!user_addr || addrlen < 2)
        return 0;

    __u16 family = 0;
    if (bpf_probe_read_user(&family, sizeof(family), user_addr) != 0)
        return 0;

    if (family == AF_INET_VAL && addrlen >= (int)sizeof(struct sockaddr_in)) {
        struct sockaddr_in sin = {};
        if (bpf_probe_read_user(&sin, sizeof(sin), user_addr) != 0)
            return 0;

        struct radr_event *e = reserve_event();
        if (!e)
            return 0;

        fill_common_meta(e, RADR_EVENT_NET_EGRESS);
        e->dst_port = swap16(sin.sin_port);
        format_ipv4(e->target, sizeof(e->target), sin.sin_addr.s_addr);
        bpf_ringbuf_submit(e, 0);
        return 0;
    }

    if (family == AF_UNIX_VAL && addrlen > 2) {
        struct radr_event *e = reserve_event();
        if (!e)
            return 0;

        fill_common_meta(e, RADR_EVENT_IPC_CONNECT);

        const char *sun_path = (const char *)user_addr + 2;
        char first = 0;
        if (bpf_probe_read_user(&first, 1, sun_path) == 0 && first == '\0') {
            /* Abstract Unix socket namespace: prefix with '@' */
            e->target[0] = '@';
            bpf_probe_read_user_str(&e->target[1], sizeof(e->target) - 1, sun_path + 1);
        } else {
            bpf_probe_read_user_str(e->target, sizeof(e->target), sun_path);
        }
        bpf_ringbuf_submit(e, 0);
    }

    return 0;
}

SEC("tracepoint/syscalls/sys_enter_sendto")
int handle_sendto_dns(struct trace_event_raw_sys_enter *ctx)
{
    unsigned long len = (unsigned long)ctx->args[2];
    const void *user_addr = (const void *)ctx->args[4];
    int addrlen = (int)ctx->args[5];
    if (!user_addr || addrlen < (int)sizeof(struct sockaddr_in))
        return 0;

    struct sockaddr_in sin = {};
    if (bpf_probe_read_user(&sin, sizeof(sin), user_addr) != 0)
        return 0;
    if (sin.sin_family != AF_INET_VAL)
        return 0;

    __u16 port = swap16(sin.sin_port);
    if (port != DNS_PORT)
        return 0;

    struct radr_event *e = reserve_event();
    if (!e)
        return 0;

    fill_common_meta(e, RADR_EVENT_NET_EGRESS);
    e->dst_port = port;
    e->byte_len = (__u32)len;
    format_ipv4(e->target, sizeof(e->target), sin.sin_addr.s_addr);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(handle_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size)
{
    (void)ctx;
    (void)msg;
    if (!sk || size == 0)
        return 0;

    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != AF_INET_VAL)
        return 0;

    __u16 dport = swap16(BPF_CORE_READ(sk, __sk_common.skc_dport));
    __u16 sport = BPF_CORE_READ(sk, __sk_common.skc_num);
    if (dport == 0 || dport == SSH_PORT || sport == SSH_PORT)
        return 0;

    __u32 daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    struct radr_event *e = reserve_event();
    if (!e)
        return 0;

    fill_common_meta(e, RADR_EVENT_NET_EGRESS);
    e->dst_port = dport;
    e->byte_len = (__u32)size;
    format_ipv4(e->target, sizeof(e->target), daddr);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("kprobe/tcp_cleanup_rbuf")
int BPF_KPROBE(handle_tcp_cleanup_rbuf, struct sock *sk, int copied)
{
    (void)ctx;
    if (!sk || copied <= 0)
        return 0;

    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (family != AF_INET_VAL)
        return 0;

    __u16 dport = swap16(BPF_CORE_READ(sk, __sk_common.skc_dport));
    __u16 sport = BPF_CORE_READ(sk, __sk_common.skc_num);
    if (dport == 0 || dport == SSH_PORT || sport == SSH_PORT)
        return 0;

    __u32 daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    struct radr_event *e = reserve_event();
    if (!e)
        return 0;

    fill_common_meta(e, RADR_EVENT_NET_INGRESS);
    e->dst_port = dport;
    e->byte_len = (__u32)copied;
    format_ipv4(e->target, sizeof(e->target), daddr);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int handle_exit(struct trace_event_raw_sched_process_template *ctx)
{
    (void)ctx;
    struct radr_event *e = reserve_event();
    if (!e)
        return 0;

    fill_common_meta(e, RADR_EVENT_EXIT);

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    int raw_exit = BPF_CORE_READ(task, exit_code);
    e->exit_signal = (__u32)(raw_exit & 0x7f);
    e->exit_code = (raw_exit >> 8) & 0xff;
    e->flags |= RADR_FLAG_HAS_EXIT_INFO;

    bpf_ringbuf_submit(e, 0);
    return 0;
}

static __always_inline int emit_escape_syscall(const char *name, __u32 name_len, bool skip_radr)
{
    struct radr_event *e = reserve_event();
    if (!e)
        return 0;

    fill_common_meta(e, RADR_EVENT_ESCAPE_SYSCALL);
    if (skip_radr && e->comm[0] == 'r' && e->comm[1] == 'a' && e->comm[2] == 'd' &&
        e->comm[3] == 'r') {
        bpf_ringbuf_discard(e, 0);
        return 0;
    }

    if (name_len > sizeof(e->target))
        name_len = sizeof(e->target);
    __builtin_memcpy(e->target, name, name_len);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_setns")
int handle_setns(struct trace_event_raw_sys_enter *ctx)
{
    (void)ctx;
    return emit_escape_syscall("setns", sizeof("setns"), false);
}

SEC("tracepoint/syscalls/sys_enter_unshare")
int handle_unshare(struct trace_event_raw_sys_enter *ctx)
{
    (void)ctx;
    return emit_escape_syscall("unshare", sizeof("unshare"), false);
}

SEC("tracepoint/syscalls/sys_enter_mount")
int handle_mount(struct trace_event_raw_sys_enter *ctx)
{
    (void)ctx;
    return emit_escape_syscall("mount", sizeof("mount"), false);
}

SEC("tracepoint/syscalls/sys_enter_pivot_root")
int handle_pivot_root(struct trace_event_raw_sys_enter *ctx)
{
    (void)ctx;
    return emit_escape_syscall("pivot_root", sizeof("pivot_root"), false);
}

SEC("tracepoint/syscalls/sys_enter_ptrace")
int handle_ptrace(struct trace_event_raw_sys_enter *ctx)
{
    (void)ctx;
    return emit_escape_syscall("ptrace", sizeof("ptrace"), false);
}

SEC("tracepoint/syscalls/sys_enter_bpf")
int handle_bpf(struct trace_event_raw_sys_enter *ctx)
{
    (void)ctx;
    return emit_escape_syscall("bpf", sizeof("bpf"), true);
}

SEC("kprobe/commit_creds")
int BPF_KPROBE(handle_commit_creds, struct cred *new_cred)
{
    (void)ctx;
    if (!new_cred)
        return 0;

    __u32 old_uid = (__u32)bpf_get_current_uid_gid();
    __u32 new_uid = BPF_CORE_READ(new_cred, uid.val);
    if (old_uid == 0 || new_uid != 0)
        return 0;

    struct radr_event *e = reserve_event();
    if (!e)
        return 0;

    fill_common_meta(e, RADR_EVENT_PRIV_ESC);
    e->byte_len = old_uid;
    __builtin_memcpy(e->target, "uid_to_root", sizeof("uid_to_root"));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_openat")
int handle_openat_exit(struct trace_event_raw_sys_exit *ctx)
{
    long ret = ctx->ret;
    if (ret != -EACCES_VAL && ret != -EPERM_VAL)
        return 0;

    __u32 uid = (__u32)bpf_get_current_uid_gid();
    if (uid == 0)
        return 0;

    struct radr_event *e = reserve_event();
    if (!e)
        return 0;

    fill_common_meta(e, RADR_EVENT_ACCESS_DENIED);
    e->byte_len = (__u32)(-ret);
    if (ret == -EACCES_VAL) {
        __builtin_memcpy(e->target, "openat:EACCES", sizeof("openat:EACCES"));
    } else {
        __builtin_memcpy(e->target, "openat:EPERM", sizeof("openat:EPERM"));
    }
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
