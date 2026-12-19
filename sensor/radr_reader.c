/* SPDX-License-Identifier: Apache-2.0 */
/*
 * rADR Userspace eBPF Ringbuf -> Content-Free JSONL Emitter
 *
 * Loads sensor/build/radr_sensor.bpf.o via libbpf, attaches all CO-RE
 * tracepoint programs, and streams struct radr_event records as compact
 * schema_version="1.0" JSONL lines matching detector/models.py.
 */

#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <netdb.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/vm_sockets.h>
#endif

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "ebpf/events.h"

static volatile sig_atomic_t g_exiting = 0;

struct reader_ctx {
    FILE *out;
    unsigned long long emitted;
    unsigned long long max_events;
};

static void handle_signal(int sig)
{
    (void)sig;
    g_exiting = 1;
}

static const char *event_type_name(unsigned int event_type)
{
    switch (event_type) {
    case RADR_EVENT_EXECVE:
        return "execve";
    case RADR_EVENT_FILE_OPEN:
        return "file_open";
    case RADR_EVENT_IPC_CONNECT:
        return "ipc_connect";
    case RADR_EVENT_NET_EGRESS:
        return "net_egress";
    case RADR_EVENT_EXIT:
        return "exit";
    case RADR_EVENT_NET_INGRESS:
        return "net_ingress";
    case RADR_EVENT_TTY_READ:
        return "tty_read";
    case RADR_EVENT_FILE_RENAME:
        return "file_rename";
    case RADR_EVENT_ESCAPE_SYSCALL:
        return "escape_syscall";
    case RADR_EVENT_PRIV_ESC:
        return "priv_esc";
    case RADR_EVENT_ACCESS_DENIED:
        return "access_denied";
    default:
        return "unknown";
    }
}

static void write_json_escaped(FILE *out, const char *str, size_t max_len)
{
    fputc('"', out);
    for (size_t i = 0; i < max_len && str[i] != '\0'; i++) {
        unsigned char c = (unsigned char)str[i];
        switch (c) {
        case '"':
            fputs("\\\"", out);
            break;
        case '\\':
            fputs("\\\\", out);
            break;
        case '\n':
            fputs("\\n", out);
            break;
        case '\r':
            fputs("\\r", out);
            break;
        case '\t':
            fputs("\\t", out);
            break;
        default:
            if (c < 0x20 || c >= 0x7f) {
                fprintf(out, "\\u%04x", (unsigned int)c);
            } else {
                fputc((int)c, out);
            }
            break;
        }
    }
    fputc('"', out);
}

static int handle_event(void *ctx_ptr, void *data, size_t data_sz)
{
    struct reader_ctx *ctx = (struct reader_ctx *)ctx_ptr;
    if (data_sz < sizeof(struct radr_event))
        return 0;

    const struct radr_event *e = (const struct radr_event *)data;

    fprintf(ctx->out,
            "{\"schema_version\":\"1.0\",\"ts_ns\":%llu,\"pid\":%u,\"tgid\":%u,"
            "\"ppid\":%u,\"ns_pid\":%u,\"uid\":%u,\"cgroup_id\":%llu,"
            "\"pid_ns_inum\":%u,\"event_type\":\"%s\",\"comm\":",
            e->ts_ns, e->pid, e->tgid, e->ppid, e->ns_pid, e->uid,
            e->cgroup_id, e->pid_ns_inum, event_type_name(e->event_type));
    write_json_escaped(ctx->out, e->comm, RADR_COMM_LEN);
    fputs(",\"target\":", ctx->out);
    write_json_escaped(ctx->out, e->target, RADR_PATH_LEN);
    fprintf(ctx->out, ",\"dst_port\":%u,\"byte_len\":%u", e->dst_port, e->byte_len);
    if (e->flags & RADR_FLAG_HAS_EXIT_INFO) {
        fprintf(ctx->out, ",\"exit_code\":%d,\"exit_signal\":%u", e->exit_code, e->exit_signal);
    }
    if (e->flags & RADR_FLAG_HAS_TTY_INFO) {
        fprintf(ctx->out, ",\"has_tty\":%s,\"stdio_piped\":%s",
                (e->flags & RADR_FLAG_HAS_TTY) ? "true" : "false",
                (e->flags & RADR_FLAG_STDIO_PIPED) ? "true" : "false");
    }
    if (e->flags & RADR_FLAG_HAS_OPEN_FLAGS) {
        fprintf(ctx->out, ",\"open_flags\":%u", e->open_flags);
    }
    fputs("}\n", ctx->out);
    if (fflush(ctx->out) != 0) {
        g_exiting = 1;
    }

    ctx->emitted++;
    if (ctx->max_events > 0 && ctx->emitted >= ctx->max_events) {
        g_exiting = 1;
    }
    return 0;
}

static int parse_host_port(const char *spec, char *host_buf, size_t host_sz, char *port_buf, size_t port_sz)
{
    const char *colon = strrchr(spec, ':');
    if (!colon || colon == spec || *(colon + 1) == '\0')
        return -1;

    size_t host_len = (size_t)(colon - spec);
    size_t port_len = strlen(colon + 1);
    if (host_len >= host_sz || port_len >= port_sz)
        return -1;

    memcpy(host_buf, spec, host_len);
    host_buf[host_len] = '\0';
    memcpy(port_buf, colon + 1, port_len + 1);
    return 0;
}

static FILE *open_tcp_stream(const char *spec)
{
    char host[256];
    char port[32];
    if (parse_host_port(spec, host, sizeof(host), port, sizeof(port)) != 0) {
        fprintf(stderr, "Invalid --tcp target %s (expected <host:port>)\n", spec);
        return NULL;
    }

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int gai_err = getaddrinfo(host, port, &hints, &res);
    if (gai_err != 0) {
        fprintf(stderr, "getaddrinfo(%s:%s) failed: %s\n", host, port, gai_strerror(gai_err));
        return NULL;
    }

    int sock_fd = -1;
    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {
        sock_fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock_fd < 0)
            continue;
        if (connect(sock_fd, rp->ai_addr, rp->ai_addrlen) == 0)
            break;
        close(sock_fd);
        sock_fd = -1;
    }
    freeaddrinfo(res);

    if (sock_fd < 0) {
        fprintf(stderr, "Failed to connect TCP stream to %s:%s: %s\n", host, port, strerror(errno));
        return NULL;
    }

    FILE *stream = fdopen(sock_fd, "w");
    if (!stream) {
        fprintf(stderr, "fdopen failed for TCP stream: %s\n", strerror(errno));
        close(sock_fd);
        return NULL;
    }
    return stream;
}

static FILE *open_vsock_stream(const char *spec)
{
#if defined(__linux__) && defined(AF_VSOCK)
    char cid_str[32];
    char port_str[32];
    if (parse_host_port(spec, cid_str, sizeof(cid_str), port_str, sizeof(port_str)) != 0) {
        fprintf(stderr, "Invalid --vsock target %s (expected <cid:port>)\n", spec);
        return NULL;
    }

    char *end_cid = NULL;
    char *end_port = NULL;
    unsigned long cid = strtoul(cid_str, &end_cid, 10);
    unsigned long port = strtoul(port_str, &end_port, 10);
    if (*end_cid != '\0' || *end_port != '\0' || port == 0) {
        fprintf(stderr, "Invalid --vsock numeric cid/port: %s\n", spec);
        return NULL;
    }

    int sock_fd = socket(AF_VSOCK, SOCK_STREAM, 0);
    if (sock_fd < 0) {
        fprintf(stderr, "Failed to open AF_VSOCK socket: %s\n", strerror(errno));
        return NULL;
    }

    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = (unsigned int)cid;
    addr.svm_port = (unsigned int)port;

    if (connect(sock_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "Failed to connect AF_VSOCK %lu:%lu: %s\n", cid, port, strerror(errno));
        close(sock_fd);
        return NULL;
    }

    FILE *stream = fdopen(sock_fd, "w");
    if (!stream) {
        fprintf(stderr, "fdopen failed for AF_VSOCK stream: %s\n", strerror(errno));
        close(sock_fd);
        return NULL;
    }
    return stream;
#else
    fprintf(stderr, "--vsock %s requires Linux AF_VSOCK support\n", spec);
    return NULL;
#endif
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [--obj <bpf.o>] [--out <file.jsonl> | --tcp <host:port> | --vsock <cid:port>] "
            "[--duration <sec>] [--max-events <n>]\n",
            prog);
}

int main(int argc, char **argv)
{
    const char *obj_path = "sensor/build/radr_sensor.bpf.o";
    const char *out_path = NULL;
    const char *tcp_target = NULL;
    const char *vsock_target = NULL;
    int duration_s = 0;
    unsigned long long max_events = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--obj") == 0 && i + 1 < argc) {
            obj_path = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--tcp") == 0 && i + 1 < argc) {
            tcp_target = argv[++i];
        } else if (strcmp(argv[i], "--vsock") == 0 && i + 1 < argc) {
            vsock_target = argv[++i];
        } else if (strcmp(argv[i], "--duration") == 0 && i + 1 < argc) {
            duration_s = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--max-events") == 0 && i + 1 < argc) {
            max_events = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            usage(argv[0]);
            return 1;
        }
    }

    int sink_count = (out_path != NULL) + (tcp_target != NULL) + (vsock_target != NULL);
    if (sink_count > 1) {
        fprintf(stderr, "Specify at most one of --out, --tcp, or --vsock\n");
        return 1;
    }

    FILE *out = stdout;
    if (out_path != NULL) {
        out = fopen(out_path, "w");
        if (!out) {
            fprintf(stderr, "Failed to open output file %s: %s\n", out_path, strerror(errno));
            return 1;
        }
    } else if (tcp_target != NULL) {
        out = open_tcp_stream(tcp_target);
        if (!out)
            return 1;
    } else if (vsock_target != NULL) {
        out = open_vsock_stream(vsock_target);
        if (!out)
            return 1;
    }
    setvbuf(out, NULL, _IOLBF, 0);

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);
    signal(SIGPIPE, SIG_IGN);

    struct bpf_object *obj = bpf_object__open_file(obj_path, NULL);
    if (!obj) {
        fprintf(stderr, "Failed to open BPF object %s: %s\n", obj_path, strerror(errno));
        if (out != stdout)
            fclose(out);
        return 1;
    }

    if (bpf_object__load(obj) != 0) {
        fprintf(stderr, "Failed to load BPF object %s (need root / CAP_BPF)\n", obj_path);
        bpf_object__close(obj);
        if (out != stdout)
            fclose(out);
        return 1;
    }

    struct bpf_link *links[32];
    size_t link_count = 0;
    struct bpf_program *prog = NULL;
    bpf_object__for_each_program(prog, obj) {
        if (link_count >= 32)
            break;
        struct bpf_link *link = bpf_program__attach(prog);
        if (!link) {
            fprintf(stderr, "Failed to attach program %s\n", bpf_program__name(prog));
            goto cleanup;
        }
        links[link_count++] = link;
    }

    int map_fd = bpf_object__find_map_fd_by_name(obj, "radr_events");
    if (map_fd < 0) {
        fprintf(stderr, "Failed to find BPF ringbuf map 'radr_events'\n");
        goto cleanup;
    }

    struct reader_ctx ctx = {
        .out = out,
        .emitted = 0,
        .max_events = max_events,
    };

    struct ring_buffer *rb = ring_buffer__new(map_fd, handle_event, &ctx, NULL);
    if (!rb) {
        fprintf(stderr, "Failed to create ring buffer reader\n");
        goto cleanup;
    }

    time_t start_t = time(NULL);
    while (!g_exiting) {
        int err = ring_buffer__poll(rb, 100);
        if (err < 0 && err != -EINTR) {
            fprintf(stderr, "ring_buffer__poll error: %d\n", err);
            break;
        }
        if (duration_s > 0 && (int)(time(NULL) - start_t) >= duration_s) {
            break;
        }
    }

    fflush(out);
    ring_buffer__free(rb);

    int stats_fd = bpf_object__find_map_fd_by_name(obj, "radr_stats");
    if (stats_fd >= 0) {
        unsigned int key = 0;
        unsigned long long drops = 0;
        if (bpf_map_lookup_elem(stats_fd, &key, &drops) == 0) {
            fprintf(stderr, "radr_reader: emitted=%llu dropped_events=%llu\n", ctx.emitted, drops);
        }
    }

cleanup:
    for (size_t i = 0; i < link_count; i++) {
        bpf_link__destroy(links[i]);
    }
    bpf_object__close(obj);
    if (out != stdout)
        fclose(out);
    return 0;
}
