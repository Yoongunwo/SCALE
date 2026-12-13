// Syscall Dispatcher generator.
// Reads the per-architecture system call table and writes generated_dispatcher.bpf.c:
//  - Syscall Dispatch Map / Probe Program Map (Invocation Map, not pinned)
//  - sched_process_fork / sched_process_exit programs that keep the
//    Syscall Dispatch Map in sync with process creation and exit
//  - one tracepoint dispatcher per system call, which tail-calls the
//    Container-Specific Probe registered for (PID, SyscallNumber)
// Copy the output to Control/src/dispatcher.bpf.c.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <jansson.h>  // Requires libjansson-dev

#define SYSCALL_TABLE "../x86-64_ABI.json"
#define OUTPUT        "generated_dispatcher.bpf.c"

static void generate_dispatcher(const char *name, int syscall_nr, FILE *out) {
    fprintf(out, "SEC(\"tracepoint/syscalls/sys_enter_%s\")\n", name);
    fprintf(out, "int trace_enter_%s(struct trace_event_raw_sys_enter *ctx) {\n", name);
    fprintf(out, "    u32 pid = bpf_get_current_pid_tgid() >> 32;\n");
    fprintf(out, "    u64 key = ((u64)pid << 32) | %d;\n", syscall_nr);
    fprintf(out, "    u32 *index = bpf_map_lookup_elem(&pid_syscall_to_index, &key);\n");
    fprintf(out, "    if (!index) return 0;\n");
    fprintf(out, "\n");
    fprintf(out, "    bpf_tail_call(ctx, &prog_array_map, *index);\n");
    fprintf(out, "    return 0;\n");
    fprintf(out, "}\n\n");
}

int main(void) {
    json_error_t error;
    json_t *root = json_load_file(SYSCALL_TABLE, 0, &error);
    if (!root) {
        fprintf(stderr, "Error parsing JSON: %s\n", error.text);
        return 1;
    }

    json_t *syscalls = json_object_get(root, "syscalls");
    if (!json_is_array(syscalls)) {
        fprintf(stderr, "Invalid JSON format: 'syscalls' not an array\n");
        json_decref(root);
        return 1;
    }

    FILE *out = fopen(OUTPUT, "w");
    if (!out) {
        perror("fopen");
        json_decref(root);
        return 1;
    }

    // Maps and process creation/exit programs
    fprintf(out,
        "#include \"vmlinux.h\"\n"
        "#include <bpf/bpf_helpers.h>\n"
        "#include <bpf/bpf_tracing.h>\n"
        "#include <bpf/bpf_core_read.h>\n"
        "\n"
        "char LICENSE[] SEC(\"license\") = \"GPL\";\n"
        "\n"
        "// 343 probes x 100 pods = 34,300 entries, so 4480 was too small.\n"
        "// The Invocation Map is not pinned: only the Manager touches it, through its own fds.\n"
        "#define MAX_ENTRIES 65536\n"
        "\n"
        "struct {\n"
        "    // __uint(type, BPF_MAP_TYPE_HASH);\n"
        "    __uint(type, BPF_MAP_TYPE_LRU_HASH);\n"
        "    __type(key, u64);\n"
        "    __type(value, u32);\n"
        "    __uint(max_entries, MAX_ENTRIES);\n"
        "} pid_syscall_to_index SEC(\".maps\");\n"
        "\n"
        "struct {\n"
        "    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);\n"
        "    __type(key, u32);\n"
        "    __type(value, u32);\n"
        "    __uint(max_entries, MAX_ENTRIES);\n"
        "} prog_array_map SEC(\".maps\");\n"
        "\n"
        "// Highest x86-64 syscall number in x86-64_ABI.json is 448\n"
        "#define MAX_SYSCALL_NR 449\n"
        "\n"
        "static __always_inline u64 dispatch_key(u32 tgid, u32 nr) {\n"
        "    return ((u64)tgid << 32) | nr;\n"
        "}\n"
        "\n"
        "static __always_inline int is_monitored(u32 tgid) {\n"
        "    u64 key = dispatch_key(tgid, 0);\n"
        "    return bpf_map_lookup_elem(&pid_syscall_to_index, &key) != NULL;\n"
        "}\n"
        "\n"
        "SEC(\"tp_btf/sched_process_fork\")\n"
        "int BPF_PROG(handle_process_fork, struct task_struct *parent, struct task_struct *child) {\n"
        "    u32 parent_tgid = parent->tgid;\n"
        "    u32 child_tgid  = child->tgid;\n"
        "\n"
        "    if (child->pid != child_tgid) return 0;\n"
        "    if (!is_monitored(parent_tgid)) return 0;\n"
        "\n"
        "    for (u32 nr = 0; nr < MAX_SYSCALL_NR; nr++) {\n"
        "        u64 pkey = dispatch_key(parent_tgid, nr);\n"
        "        u32 *index = bpf_map_lookup_elem(&pid_syscall_to_index, &pkey);\n"
        "        if (!index) continue;\n"
        "        u64 ckey = dispatch_key(child_tgid, nr);\n"
        "        u32 value = *index;\n"
        "        bpf_map_update_elem(&pid_syscall_to_index, &ckey, &value, BPF_ANY);\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
        "\n"
        "SEC(\"tracepoint/sched/sched_process_exit\")\n"
        "int handle_process_exit(void *ctx) {\n"
        "    u64 pid_tgid = bpf_get_current_pid_tgid();\n"
        "    u32 pid  = (u32)pid_tgid;\n"
        "    u32 tgid = (u32)(pid_tgid >> 32);\n"
        "\n"
        "    if (pid != tgid) return 0;\n"
        "    if (!is_monitored(tgid)) return 0;\n"
        "\n"
        "    for (u32 nr = 0; nr < MAX_SYSCALL_NR; nr++) {\n"
        "        u64 key = dispatch_key(tgid, nr);\n"
        "        bpf_map_delete_elem(&pid_syscall_to_index, &key);\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
        "\n"
    );

    // One dispatcher per system call
    size_t index;
    json_t *syscall;
    json_array_foreach(syscalls, index, syscall) {
        json_t *name = json_object_get(syscall, "name");
        json_t *nr = json_object_get(syscall, "number");
        if (!json_is_string(name) || !json_is_integer(nr))
            continue;
        generate_dispatcher(json_string_value(name), (int)json_integer_value(nr), out);
    }

    fclose(out);
    json_decref(root);
    printf("[+] Wrote %s\n", OUTPUT);
    return 0;
}
