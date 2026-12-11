/* Keep-awake loop: holds one CPU out of the idle state by executing the PAUSE instruction (x86) in an endless loop.
   It is started once per CPU, pinned to it and at the SCHED_IDLE class (bench/keepawake.py), so it runs only when the CPU would
   otherwise halt and gives way at once to any other task. It ends with its parent, so that no loop outlives the process that
   started it; the kernel sends the parent-death signal when the thread that started the loop exits, which is why only the main
   thread starts loops. */
#include <signal.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(void)
{
    pid_t parent = getppid();

    prctl(PR_SET_PDEATHSIG, SIGTERM);
    if (getppid() != parent)        /* the parent was gone before the signal was set */
        return 1;
    for (;;)
        __builtin_ia32_pause();
}
