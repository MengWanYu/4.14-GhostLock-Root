#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
/* wt5: plain O_WRONLY (no O_TRUNC) block write tool.
 * usage: wt5 <srcfile> <dstdev> <block>    (bs=4096)
 * reads whole srcfile (must be 4096-aligned len), lseek(block*4096), write. */
int main(int argc, char **argv) {
    if (argc != 4) { fprintf(stderr, "usage: %s src dst block\n", argv[0]); return 2; }
    int sfd = open(argv[1], O_RDONLY);
    if (sfd < 0) { perror("open src"); return 3; }
    static char buf[1 << 20];
    ssize_t n = 0, r;
    while ((r = read(sfd, buf + n, sizeof(buf) - n)) > 0) n += r;
    if (r < 0) { perror("read src"); return 4; }
    close(sfd);
    int dfd = open(argv[2], O_WRONLY);
    if (dfd < 0) { fprintf(stderr, "open dst O_WRONLY: %s\n", strerror(errno)); return 5; }
    if (lseek(dfd, (off_t)atol(argv[3]) * 4096, SEEK_SET) < 0) { perror("lseek"); close(dfd); return 6; }
    ssize_t off = 0;
    while (off < n) {
        ssize_t w = write(dfd, buf + off, n - off);
        if (w < 0) { fprintf(stderr, "write: %s\n", strerror(errno)); close(dfd); return 7; }
        off += w;
    }
    if (fsync(dfd) < 0) perror("fsync (nonfatal)");
    if (close(dfd) < 0) { fprintf(stderr, "close: %s\n", strerror(errno)); return 8; }
    fprintf(stderr, "wt5: wrote %zd bytes at block %s\n", n, argv[3]);
    return 0;
}
