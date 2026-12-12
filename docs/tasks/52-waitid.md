# 52 Stop and continue waits after exit

A continued child can exit before its parent calls waitid(WCONTINUED).
The procfd test used to leave this ordering to the scheduler. It could
then sleep indefinitely because a zombie still counted as an eligible
child for the requested event.

A standalone probe on Linux 7.0.0-48 and Lynux stopped and continued a
child, observed exit with WNOWAIT, then polled for continuation. Linux
returned ECHILD. Lynux returned zero with no event before the fix.

The procfd regression uses a pipe to hold a live child for the positive
case. A second child exits first so the negative case is deterministic.
It checks WSTOPPED and WCONTINUED with WNOHANG, blocking WCONTINUED,
and a final WEXITED to ensure the zombie is still reapable.
