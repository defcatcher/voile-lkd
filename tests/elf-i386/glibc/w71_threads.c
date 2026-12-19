// Witness: glibc threads in a 32-bit process: mutex, condition variable, __thread, robust mutex, timed waits.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <semaphore.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER, robust;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static int counter, ready;
static __thread int mine = 41;
static volatile sig_atomic_t got_signal;
static void on_usr1(int s) { got_signal = s; }

static void* worker(void* arg) {
  int id = (int)arg;
  mine += id;
  pthread_mutex_lock(&lock);
  while (!ready) pthread_cond_wait(&cond, &lock);
  pthread_mutex_unlock(&lock);
  for (int i = 0; i < 20000; i++) {
    pthread_mutex_lock(&lock);
    counter++;
    pthread_mutex_unlock(&lock);
  }
  return (void*)(mine - id);
}

static void* die_holding(void* arg) {
  (void)arg;
  pthread_mutex_lock(&robust);
  return 0;
}

static volatile sig_atomic_t async_hits, spinning;
static void on_usr2(int s) {
  (void)s;
  async_hits++;
  volatile double dirty = 1e100;
  dirty *= 3.0;
}
// Integer and floating-point state that an asynchronous signal must not disturb.
static void* spinner(void* arg) {
  (void)arg;
  uint32_t a = 0, b = 0;
  double f = 0, g = 0;
  spinning = 1;
  while (async_hits < 200) {
    a += 3, b += 7, f += 0.5, g += 0.25;
    if (a * 7u != b * 3u || f != g * 2) return (void*)1;
  }
  return 0;
}

static int fds[2];
static void* reader(void* arg) {
  char c = 0;
  long n = read(fds[0], &c, 1);
  (void)arg;
  return (void*)(n == 1 && c == 'r' ? 0L : 1L);
}

#define CHECK(c, what) do { if (!(c)) { printf("FAIL %s (errno %d)\n", what, errno); return 1; } } while (0)

int main(void) {
  pthread_t th[4];
  for (int i = 0; i < 4; i++) CHECK(pthread_create(&th[i], 0, worker, (void*)(i + 1)) == 0, "pthread_create");
  pthread_mutex_lock(&lock);
  ready = 1;
  pthread_cond_broadcast(&cond);
  pthread_mutex_unlock(&lock);
  for (int i = 0; i < 4; i++) {
    void* r;
    CHECK(pthread_join(th[i], &r) == 0 && (int)r == 41, "pthread_join and __thread");
  }
  CHECK(counter == 80000, "mutex");
  CHECK(mine == 41, "main thread keeps its __thread value");

  pthread_mutexattr_t a;
  pthread_mutexattr_init(&a);
  pthread_mutexattr_setrobust(&a, PTHREAD_MUTEX_ROBUST);
  pthread_mutex_init(&robust, &a);
  pthread_t dead;
  CHECK(pthread_create(&dead, 0, die_holding, 0) == 0 && pthread_join(dead, 0) == 0, "robust thread");
  CHECK(pthread_mutex_lock(&robust) == EOWNERDEAD, "robust list reports the dead owner");
  CHECK(pthread_mutex_consistent(&robust) == 0 && pthread_mutex_unlock(&robust) == 0, "robust recovery");

  struct timespec ts, t0, t1;
  clock_gettime(CLOCK_REALTIME, &ts);
  ts.tv_nsec += 50 * 1000 * 1000;
  if (ts.tv_nsec >= 1000000000) ts.tv_nsec -= 1000000000, ts.tv_sec++;
  clock_gettime(CLOCK_MONOTONIC, &t0);
  pthread_mutex_lock(&lock);
  CHECK(pthread_cond_timedwait(&cond, &lock, &ts) == ETIMEDOUT, "pthread_cond_timedwait times out");
  pthread_mutex_unlock(&lock);
  sem_t sem;
  sem_init(&sem, 0, 0);
  clock_gettime(CLOCK_REALTIME, &ts);
  CHECK(sem_timedwait(&sem, &ts) == -1 && errno == ETIMEDOUT, "sem_timedwait times out");
  usleep(1000);
  clock_gettime(CLOCK_MONOTONIC, &t1);
  CHECK((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000 >= 45, "the wait really waited");
  struct timespec nap = {0, 2000000};
  CHECK(nanosleep(&nap, 0) == 0 && clock_nanosleep(CLOCK_MONOTONIC, 0, &nap, 0) == 0, "nanosleep");

  signal(SIGUSR1, on_usr1);
  CHECK(pthread_kill(pthread_self(), SIGUSR1) == 0 && got_signal == SIGUSR1, "signal() and pthread_kill");
  struct sigaction sa = {0};
  sa.sa_handler = on_usr2;
  sa.sa_flags = SA_RESTART;
  sigaction(SIGUSR2, &sa, 0);
  pthread_t s;
  void* r = (void*)1;
  CHECK(pthread_create(&s, 0, spinner, 0) == 0, "spinner");
  while (!spinning) usleep(100);
  while (async_hits < 200) {
    int before = async_hits;
    CHECK(pthread_kill(s, SIGUSR2) == 0, "pthread_kill");
    while (async_hits == before) sched_yield();
  }
  CHECK(pthread_join(s, &r) == 0 && r == 0, "registers and FPU survive 200 asynchronous signals");

  CHECK(pipe(fds) == 0 && pthread_create(&s, 0, reader, 0) == 0, "reader");
  usleep(20000);
  int before = async_hits;
  pthread_kill(s, SIGUSR2);
  while (async_hits == before) sched_yield();
  usleep(5000);
  CHECK(write(fds[1], "r", 1) == 1 && pthread_join(s, &r) == 0 && r == 0, "SA_RESTART restarts the interrupted read");
  puts("w71_threads: PASS");
  return 0;
}
