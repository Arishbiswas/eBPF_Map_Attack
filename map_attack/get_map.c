#include <linux/bpf.h>
#include <bpf/libbpf.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>

// Function to retrieve the map information, including name and type
int get_bpf_map_info() {
    int err, map_id = 0;
    
    
     
     // Retrieve and print the process ID
    pid_t pid = getpid();
    printf("Userspace program PID: %d\n", pid);

    // Loop over all eBPF maps
    while (true) {
        // Get the next map ID starting from 0 or the last map ID found
        err = bpf_map_get_next_id(map_id, &map_id);
        if (err) {
            if (errno == ENOENT) {
                // No more maps to iterate over
                break;
            }
            perror("Error retrieving next map ID");
            return -1;
        }

        // Get file descriptor (FD) for the map using the map ID
        int map_fd = bpf_map_get_fd_by_id(map_id);
        if (map_fd < 0) {
            perror("Failed to get map FD");
            return -1;
        }

        // Define and retrieve map information using the file descriptor
        struct bpf_map_info map_info = {};
        __u32 info_len = sizeof(map_info);

        err = bpf_obj_get_info_by_fd(map_fd, &map_info, &info_len);
        if (err) {
            perror("Failed to get map info");
            close(map_fd);
            return -1;
        }

        // Print out the map details (Name, Type, and other information)
        printf("Map ID: %d, Map Name: %s, Map Type: %d, Key Size: %u, Value Size: %u, Max Entries: %u\n",
               map_id, map_info.name, map_info.type, map_info.key_size, map_info.value_size, map_info.max_entries);

        close(map_fd); // Close the map FD when done
    }

    return 0;
}

int main() {
    if (get_bpf_map_info() < 0) {
        fprintf(stderr, "Failed to retrieve eBPF map information.\n");
        return 1;
 }
    return 0;
}
