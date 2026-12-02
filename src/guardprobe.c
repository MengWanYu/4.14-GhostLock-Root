/* guardprobe — errno-level read-only probes for the vivo guard surface.
 * SAFETY: never delivers signals (kill(pid,0) only), never writes to targets.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const char *e(int r){ return r==0?"ok":strerror(r); }

static void probe_kill(const char *name, pid_t p){
    errno=0; int r=kill(p,0); int er=r==0?0:errno;
    printf("kill0 %-14s pid=%-6d rc=%d errno=%d(%s)\n", name,p,r,er,e(er));
}
static void probe_read(const char *name, pid_t p, const char *f){
    char path[64]; snprintf(path,sizeof path,"/proc/%d/%s",p,f);
    errno=0; int fd=open(path,O_RDONLY); int er=errno;
    if(fd<0){ printf("open  %-14s %-18s errno=%d(%s)\n",name,path,er,e(er)); return; }
    char b[64]={0}; ssize_t n=read(fd,b,sizeof b-1); int er2=errno;
    printf("read  %-14s %-18s n=%zd%s%s\n",name,path,n, n<0?" errno=":"", n<0?e(er2):"");
    close(fd);
}
int main(int argc,char**argv){
    (void)argc;(void)argv;
    probe_kill("self", getpid());
    const struct { const char*n; pid_t p; } tg[] = {
        {"vivo_daemon",794},{"slad",2617},{"init",1},
    };
    for(unsigned i=0;i<sizeof tg/sizeof tg[0];i++) probe_kill(tg[i].n,tg[i].p);
    for(unsigned i=0;i<sizeof tg/sizeof tg[0];i++){
        probe_read(tg[i].n,tg[i].p,"maps");
        probe_read(tg[i].n,tg[i].p,"exe");
        probe_read(tg[i].n,tg[i].p,"status");
    }
    return 0;
}
