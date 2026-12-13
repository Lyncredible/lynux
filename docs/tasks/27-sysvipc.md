# 27: System V IPC

Goal: shmget/semop/msgsnd and friends as Linux, per IPC namespace;
`ipcs`, `ipcmk` and `ipcrm` work.

- [x] `ipc.rs`: ids (seq * 32768 + index), keys, IPC_CREAT/IPC_EXCL,
  ipcperms (owner, group, other; CAP_IPC_OWNER), IPC_SET/IPC_RMID for the
  owner, creator or CAP_SYS_ADMIN.
- [x] Shared memory: segments are anonymous tmpfs files mapped shared;
  shmat (SHM_RDONLY, SHM_RND, SHM_REMAP, SHM_EXEC), shmdt, attach counts,
  removal deferred until the last detach (key released at once),
  IPC_STAT/SET/RMID/INFO, SHM_INFO/STAT/STAT_ANY/LOCK/UNLOCK.
- [x] Semaphores: atomic semop/semtimedop, blocking with GETNCNT/GETZCNT,
  IPC_NOWAIT, SEM_UNDO applied at process exit, SETVAL/SETALL clear undo,
  EIDRM for waiters on removal, GETPID/GETVAL/GETALL, *_STAT/INFO.
- [x] Message queues: msgsnd blocking on a full queue, msgrcv by type (0,
  >0, <0, MSG_EXCEPT), MSG_NOERROR, MSG_COPY, E2BIG, ENOMSG, EIDRM,
  qbytes via IPC_SET (above 16384 needs CAP_SYS_RESOURCE).
- [x] `/proc/sysvipc/{shm,sem,msg}`, `/proc/sys/kernel/{shmmax,shmall,
  shmmni,shm_rmid_forced,sem,msgmax,msgmnb,msgmni}` (read-only defaults).
- Limits: undo lists are per process (not shared by CLONE_SYSVSEM between
  processes); limits are fixed.

Exit releases a thread's address space before the parent is notified
(Linux exit_mm), so a zombie, even one a tracer holds, has no attachments
or mappings. Before this, `sysvipc` could see shm_nattch 2 after waitpid.

Tests: `sysvipc` (C; also passes on real Linux), `exitmm`, `ipc` (ipcmk, ipcs -m/-s/
-q/-i/-l/-u, ipcrm, python multiprocessing shared memory).
