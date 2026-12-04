#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <linux/types.h>  
//#include <stdint.h> 

typedef unsigned int u32;
typedef unsigned long long u64;

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u64);
} example_map SEC(".maps");

SEC("xdp")
int bpf_prog(void *ctx) {
    u32 key = 0;
    u64 *val;

    // Lookup the value in the map
    val = bpf_map_lookup_elem(&example_map, &key);
    if (val) {
        *val += 1;  
    }

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
