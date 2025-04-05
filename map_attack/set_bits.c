#include <linux/bpf.h>
#include <sys/syscall.h>
#include <stdio.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>

int main() {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr)); 

    // Set BPF helper bits
    attr.security_helper_bits = 0xFF; // Enable all helper bits
    
    pid_t pid = getpid();
    pid_t ppid = getppid();
    printf("Userspace program PID, PPID: %d, %d\n", pid, ppid);
    int iterations = 94;
 
    int res = syscall(SYS_bpf, BPF_HELPER_BITS_SET, &attr, sizeof(attr));
    if (res < 0) {
        perror("failed to set bpf_helper_bits");
        return 1;
    }
    printf("Successfully set all BPF helper bits.\n");

    // Retrieve map FD by ID
    memset(&attr, 0, sizeof(attr)); // Clear the attr structure
    attr.map_id = 4;               // Set the map ID
    
    for (int i = 0; i < iterations; i++){
    	int fd = syscall(SYS_bpf, BPF_MAP_GET_FD_BY_ID, &attr, sizeof(attr));
    	if (fd < 0) {
        	perror("bpf(BPF_MAP_GET_FD_BY_ID) failed");
        	return 1;
    	}

    	printf("Map FD is %d\n", fd);
    }
    return 0;
}



