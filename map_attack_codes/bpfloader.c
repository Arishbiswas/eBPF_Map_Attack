#include <stdint.h>
#include <stdio.h>
#include <errno.h>
#include <bpf/libbpf.h>
#include <net/if.h>  
#include <linux/if_link.h>
#include <unistd.h>  // For sleep
int main() {
    struct bpf_object *obj;
    struct bpf_program *prog;
    int ifindex, prog_fd, err;
    int map_fd;  // File descriptor for the eBPF map
    uint32_t key = 0;
    uint64_t value;
     // Retrieve and print the process ID
    pid_t pid = getpid();
    printf("Userspace program PID: %d\n", pid);
    pid_t ppid = getppid();
    printf("Userspace program parent PID: %d\n", ppid);

    // Open the compiled BPF object file (compiled with Clang)
    obj = bpf_object__open_file("map.o", NULL);
    if (!obj) {
        fprintf(stderr, "Error opening BPF object file\n");
        return 1;
    }

    // Load the BPF program into the kernel
    err = bpf_object__load(obj);
    if (err) {
        fprintf(stderr, "Error loading BPF object file: %d\n", err);
        return 1;
    }

    // **Debugging: List all sections found in the object file**
    printf("Listing all BPF program sections in the object file:\n");
    bpf_object__for_each_program(prog, obj) {
        const char *section_name = bpf_program__section_name(prog);
        printf("Found program section: %s\n", section_name);
    }

    // Find the XDP program in the BPF object file
    prog = bpf_object__find_program_by_title(obj, "xdp");
    if (!prog) {
        fprintf(stderr, "Error finding XDP program in the object file\n");
        return 1;
    }

    // Get the file descriptor for the loaded XDP program
    prog_fd = bpf_program__fd(prog);

    // Attach the XDP program to the network interface (e.g., lo)
    ifindex = if_nametoindex("lo");  // Use loopback interface (lo)
    if (ifindex == 0) {
        perror("if_nametoindex");
        return 1;
    }

     err = bpf_set_link_xdp_fd(ifindex, prog_fd, XDP_FLAGS_UPDATE_IF_NOEXIST);
    if (err < 0) {
        fprintf(stderr, "Error attaching XDP program: %d\n", err);
        return 1;
    }

    printf("XDP program loaded and attached to interface 'lo'\n");
    
    
     map_fd = bpf_object__find_map_fd_by_name(obj, "example_map");
    if (map_fd < 0) {
        fprintf(stderr, "Error finding map in the object file\n");
        return 1;
    }

        // look up the value in the map
    printf("The map values are..\n");
    while (1) { 
        err = bpf_map_lookup_elem(map_fd, &key, &value);
        if (err) {
            fprintf(stderr, "Error looking up value in map: %d\n", err);
            return 1;
        }

        printf("Value at key %u: %llu\n", key, value);

        // Sleep for 1 second before checking again
       // sleep(1);
    }
    return 0;
}


