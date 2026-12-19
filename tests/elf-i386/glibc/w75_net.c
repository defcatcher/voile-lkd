// Witness: sockets through the i386 socketcall and direct calls, poll, epoll and select in a 32-bit glibc process.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

#define CHECK(c, what) do { if (!(c)) { printf("FAIL %s (errno %d)\n", what, errno); return 1; } } while (0)

static int passfd(int s, int fd) {
  char c = 'f', ctl[CMSG_SPACE(sizeof(int))] = {0};
  struct iovec io = {&c, 1};
  struct msghdr m = {0};
  m.msg_iov = &io;
  m.msg_iovlen = 1;
  m.msg_control = ctl;
  m.msg_controllen = sizeof ctl;
  struct cmsghdr* h = CMSG_FIRSTHDR(&m);
  h->cmsg_level = SOL_SOCKET;
  h->cmsg_type = SCM_RIGHTS;
  h->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(h), &fd, sizeof fd);
  return sendmsg(s, &m, 0) == 1;
}

static int recvfd(int s) {
  char c, ctl[CMSG_SPACE(sizeof(int)) + 64];
  struct iovec io = {&c, 1};
  struct msghdr m = {0};
  m.msg_iov = &io;
  m.msg_iovlen = 1;
  m.msg_control = ctl;
  m.msg_controllen = sizeof ctl;
  if (recvmsg(s, &m, MSG_CMSG_CLOEXEC) != 1 || c != 'f') return -1;
  struct cmsghdr* h = CMSG_FIRSTHDR(&m);
  if (!h || h->cmsg_level != SOL_SOCKET || h->cmsg_type != SCM_RIGHTS || h->cmsg_len != CMSG_LEN(sizeof(int))) return -1;
  if (CMSG_NXTHDR(&m, h)) return -1;
  int fd;
  memcpy(&fd, CMSG_DATA(h), sizeof fd);
  return fd;
}

int main(void) {
  int lst = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(lst >= 0, "socket");
  int one = 1;
  CHECK(setsockopt(lst, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) == 0, "setsockopt");
  struct timeval tv = {2, 500000}, got = {0, 0};
  CHECK(setsockopt(lst, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == 0, "SO_RCVTIMEO set");
  socklen_t l = sizeof got;
  CHECK(getsockopt(lst, SOL_SOCKET, SO_RCVTIMEO, &got, &l) == 0 && got.tv_sec == 2 && l == sizeof got, "SO_RCVTIMEO get");
  struct sockaddr_in a = {0};
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  CHECK(bind(lst, (void*)&a, sizeof a) == 0 && listen(lst, 4) == 0, "bind/listen");
  l = sizeof a;
  CHECK(getsockname(lst, (void*)&a, &l) == 0 && a.sin_port != 0, "getsockname");
  int cl = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(connect(cl, (void*)&a, sizeof a) == 0, "connect");
  struct sockaddr_in peer;
  l = sizeof peer;
  int sv = accept4(lst, (void*)&peer, &l, SOCK_CLOEXEC);
  CHECK(sv >= 0 && peer.sin_family == AF_INET, "accept4");
  CHECK(send(cl, "ping", 4, 0) == 4, "send");

  struct pollfd p = {sv, POLLIN, 0};
  CHECK(poll(&p, 1, 2000) == 1 && (p.revents & POLLIN), "poll");
  int ep = epoll_create1(EPOLL_CLOEXEC);
  struct epoll_event ev = {EPOLLIN, {.u64 = 0x1122334455667788ull}}, out[4];
  CHECK(ep >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, sv, &ev) == 0, "epoll_ctl");
  CHECK(epoll_wait(ep, out, 4, 2000) == 1 && out[0].data.u64 == 0x1122334455667788ull && (out[0].events & EPOLLIN),
        "epoll_wait");
  fd_set rs;
  FD_ZERO(&rs);
  FD_SET(sv, &rs);
  struct timeval wait = {2, 0};
  CHECK(select(sv + 1, &rs, 0, 0, &wait) == 1 && FD_ISSET(sv, &rs), "select");
  char buf[16] = {0};
  CHECK(recv(sv, buf, sizeof buf, 0) == 4 && memcmp(buf, "ping", 4) == 0, "recv");
  struct iovec io[2] = {{"po", 2}, {"ng", 2}};
  CHECK(writev(sv, io, 2) == 4, "writev");
  CHECK(recv(cl, buf, 4, MSG_WAITALL) == 4 && memcmp(buf, "pong", 4) == 0, "what writev sent");
  CHECK(shutdown(cl, SHUT_WR) == 0 && recv(sv, buf, 4, 0) == 0, "shutdown");

  int u = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in ua = a, from;
  ua.sin_port = 0;
  CHECK(bind(u, (void*)&ua, sizeof ua) == 0, "udp bind");
  l = sizeof ua;
  getsockname(u, (void*)&ua, &l);
  CHECK(sendto(u, "dg", 2, 0, (void*)&ua, sizeof ua) == 2, "sendto");
  l = sizeof from;
  CHECK(recvfrom(u, buf, sizeof buf, 0, (void*)&from, &l) == 2 && from.sin_port == ua.sin_port, "recvfrom");

  int pair[2], pipefd[2];
  CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0 && pipe(pipefd) == 0, "socketpair");
  CHECK(passfd(pair[0], pipefd[1]), "sendmsg SCM_RIGHTS");
  int dupw = recvfd(pair[1]);
  CHECK(dupw >= 0 && write(dupw, "z", 1) == 1 && read(pipefd[0], buf, 1) == 1 && buf[0] == 'z', "recvmsg SCM_RIGHTS");

  struct mmsghdr mm[2];
  memset(mm, 0, sizeof mm);
  struct iovec mio[2] = {{"a1", 2}, {"b22", 3}};
  for (int i = 0; i < 2; i++) mm[i].msg_hdr.msg_iov = &mio[i], mm[i].msg_hdr.msg_iovlen = 1;
  CHECK(sendmmsg(pair[0], mm, 2, 0) == 2 && mm[0].msg_len == 2 && mm[1].msg_len == 3, "sendmmsg");
  char r1[2], r2[3];
  struct iovec rio[2] = {{r1, 2}, {r2, 3}};
  for (int i = 0; i < 2; i++) mm[i].msg_hdr.msg_iov = &rio[i], mm[i].msg_len = 0;
  CHECK(recvmmsg(pair[1], mm, 2, MSG_DONTWAIT, 0) == 2 && mm[1].msg_len == 3 && memcmp(r2, "b22", 3) == 0, "recvmmsg");

#ifdef SYS_socketcall
  uint32_t sc[3] = {AF_UNIX, SOCK_STREAM, 0};
  int s = syscall(SYS_socketcall, 1, sc);
  CHECK(s >= 0 && close(s) == 0, "socketcall(SYS_SOCKET)");
  CHECK(syscall(SYS_socketcall, 99, sc) == -1 && errno == EINVAL, "socketcall with a bad number");
  CHECK(syscall(SYS_socketcall, 1, 4) == -1 && errno == EFAULT, "socketcall with a bad pointer");
#endif
  int efd = eventfd(3, 0);
  uint64_t v = 0;
  CHECK(efd >= 0 && read(efd, &v, 8) == 8 && v == 3, "eventfd");
  puts("w75_net: PASS");
  return 0;
}
