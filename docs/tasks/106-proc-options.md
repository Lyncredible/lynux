# 106. proc mount options: hidepid=, gid=, subset=pid

Was: `mount -t proc -o hidepid=2 proc /x` was accepted, but the options
were ignored, not shown in /proc/mounts, and every user could see and read
every process. A bad value (hidepid=9, subset=bogus) was not refused.

Each proc mount is now its own instance (`kernel/src/fs/procfs.rs`) with
its options, as on Linux since 5.8:

- [x] hidepid=0|off, 1|noaccess, 2|invisible, 4|ptraceable; gid=N;
  subset=pid. Any other value gives EINVAL.
- [x] noaccess: /proc/PID is listed and can be stat'ed, but opening,
  reading or listing another user's process gives EPERM.
- [x] invisible and ptraceable: another user's process is not listed and
  gives ENOENT. Members of gid= see everything for noaccess and invisible,
  but not for ptraceable (only processes the caller may ptrace).
- [x] subset=pid: only self, thread-self and the PID directories.
- [x] Shown in /proc/mounts and mountinfo as Linux does
  (",gid=5,hidepid=invisible", ",subset=pid").
- [x] remount (mount(2) MS_REMOUNT and fsconfig reconfigure) changes the
  options given and keeps the rest.
- [x] An unknown option is refused (EINVAL), as Linux; pidns= is accepted
  but not acted on yet.

Test: `prochidepid` (tests/scripts/prochidepid.sh), whose expected output
was taken from Ubuntu's 7.0 kernel.
