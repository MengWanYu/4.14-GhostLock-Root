#ifndef __KSU_Y7S_COMPAT_H
#define __KSU_Y7S_COMPAT_H
#include <linux/version.h>
/* y7s-adapt: mainline 4.14 没有的 android-common 宏统一在此补。
 * 由 Kbuild 的 -include 全局注入（见 ksu_414_patch.py P11b）。 */
#ifndef __nocfi
#define __nocfi
#endif
/* strncpy_from_user_nofault 是 5.8+ 名字，4.14 叫 strncpy_from_unsafe。
 * 注意：copy_{from,to}_user_nofault 映射到 probe_kernel_{read,write} 在
 * ARM64_PAN 下读用户地址会 -EFAULT（不崩）——但唯一调用点在 kprobe
 * handler 里，本内核 KPROBES 关闭，路径已死，映射安全。 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
#define strncpy_from_user_nofault(dst, src, count) strncpy_from_unsafe(dst, src, count)
#define copy_from_user_nofault(dst, src, size) probe_kernel_read(dst, src, size)
#define copy_to_user_nofault(dst, src, size) probe_kernel_write(dst, src, size)
#endif
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 16, 0)
/* __poll_t 是 4.16 引入；EPOLL*→POLL* 别名是 4.16 linux/poll.h 的原生做法
 * （4.14 的 uapi eventpoll.h 反而不自洽：EPOLL_WAKEUP 用了 capable()）。 */
#define __poll_t unsigned int
#define EPOLLIN POLLIN
#define EPOLLPRI POLLPRI
#define EPOLLOUT POLLOUT
#define EPOLLERR POLLERR
#define EPOLLHUP POLLHUP
#define EPOLLNVAL POLLNVAL
#define EPOLLRDNORM POLLRDNORM
#define EPOLLRDBAND POLLRDBAND
#define EPOLLWRNORM POLLWRNORM
#define EPOLLWRBAND POLLWRBAND
#define EPOLLMSG POLLMSG
#define EPOLLRDHUP POLLRDHUP
#endif
#ifndef struct_size
/* struct_size 是 5.0 加入 overflow.h 的；4.14.186 的 overflow.h 没有 */
#define struct_size(p, member, count) (sizeof(*(p)) + (count) * sizeof(*(p)->member))
#endif
#ifndef fallthrough
/* fallthrough 关键字宏是 5.4+（compiler_attributes.h） */
#define fallthrough do { } while (0) /* fall through */
#endif
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 1, 0)
/* strscpy_pad 是 5.1+；4.14 用 strlcpy + 手动清余量等价复刻 */
#define strscpy_pad(dst, src, size) ({                                                \
    size_t __ss_len = strlcpy((dst), (src), (size));                                  \
    if (__ss_len < (size))                                                            \
        memset((char *)(dst) + __ss_len, 0, (size) - __ss_len);                       \
    __ss_len;                                                                         \
})
#endif
#ifndef kvcalloc
/* kvcalloc 是 4.18+；kvzalloc 4.14 已有，语义等价（乘积为 0 也安全） */
#define kvcalloc(n, size, flags) kvzalloc((size_t)(n) * (size), (flags))
#endif
#endif /* __KSU_Y7S_COMPAT_H */
