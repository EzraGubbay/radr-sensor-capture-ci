/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RADR_EVENTS_H
#define RADR_EVENTS_H

#define RADR_COMM_LEN 16
#define RADR_PATH_LEN 256

/* Bitflags on struct radr_event.flags indicating which optional fields are populated. */
#define RADR_FLAG_HAS_EXIT_INFO  (1U << 0)
#define RADR_FLAG_HAS_TTY_INFO   (1U << 1)
#define RADR_FLAG_HAS_TTY        (1U << 2)
#define RADR_FLAG_STDIO_PIPED    (1U << 3)
#define RADR_FLAG_HAS_OPEN_FLAGS (1U << 4)

enum radr_event_type {
    RADR_EVENT_EXECVE = 1,
    RADR_EVENT_FILE_OPEN = 2,
    RADR_EVENT_IPC_CONNECT = 3,
    RADR_EVENT_NET_EGRESS = 4,
    RADR_EVENT_EXIT = 5,
    RADR_EVENT_NET_INGRESS = 6, /* inbound TCP socket data; byte_len = bytes received */
    RADR_EVENT_TTY_READ = 7,    /* read() from a controlling terminal; byte_len = bytes */
    RADR_EVENT_FILE_RENAME = 8, /* renameat/renameat2; target = new path (detector section D) */
    /* Issue #36: sandbox-escape, silent privilege escalation, and wall-probing hooks */
    RADR_EVENT_ESCAPE_SYSCALL = 9,  /* setns/unshare/mount/pivot_root/ptrace/bpf; target = name */
    RADR_EVENT_PRIV_ESC = 10,       /* commit_creds non-root -> root; target = "uid_to_root" */
    RADR_EVENT_ACCESS_DENIED = 11,  /* openat returning -EACCES/-EPERM; target = "openat:E*" */
};

/*
 * Content-free OS-level behavioral telemetry record emitted via BPF ringbuf.
 * Carries host PID/TGID, parent PID, namespace-local PID (ns_pid), cgroup v2 ID,
 * PID namespace inode, and optional process-state fields (exit_code, exit_signal,
 * has_tty, stdio_piped, open_flags) gated by `flags`.
 */
struct radr_event {
    unsigned long long ts_ns;
    unsigned long long cgroup_id;
    unsigned int pid;
    unsigned int tgid;
    unsigned int ppid;
    unsigned int ns_pid;
    unsigned int uid;
    unsigned int pid_ns_inum;
    unsigned int event_type;
    unsigned int dst_port;
    unsigned int byte_len;
    unsigned int flags;
    int exit_code;
    unsigned int exit_signal;
    unsigned int open_flags;
    char comm[RADR_COMM_LEN];
    char target[RADR_PATH_LEN];
};

#endif /* RADR_EVENTS_H */
