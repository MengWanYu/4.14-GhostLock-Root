#include <stdio.h>
#include <unistd.h>
#include <sys/syscall.h>
int main(void) {
    long r = syscall(147, getuid(), getuid(), getuid()); /* __NR_setresuid per this kernel */
    printf("setresuid(147) = %ld errno=%d\n", r, (r < 0) ? __builtin_frame_address(0) ? 0 : 0 : 0);
    return 0;
}
