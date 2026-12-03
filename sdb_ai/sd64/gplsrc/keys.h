/* KEYS.H
 * Keys for C implementation of BASIC functions
 * Copyright (c) 2006 Ladybridge Systems, All Rights Reserved
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3, or (at your option)
 * any later version.
 * 
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 * 
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software Foundation,
 * Inc., 59 Temple Place - Suite 330, Boston, MA 02111-1307, USA.
 * 
 * START-HISTORY:
 * 02 Dec 26 dm  S.319: K_OS_SDSYS_USER (174), as Windows has it: this process was admitted to SDSYS (the way back with LOGTO SDSYS).
 * 18 Nov 26 dm  S.267: K_SDSYS_LOCAL (175), a listed user's ssh login from this computer reaching SDSYS (sd_localsdsys.c); 174 stays Windows' K_OS_SDSYS_USER.
 * 17 Nov 26 dm  S.62 P-1013, P-1014 (the owner's decision): K_REAL_USER (90) removed - no program asked it and the kernel no longer answered it; 90 is retired, never reused.
 * 15 Nov 26 dm  S.242 stage 3: K_XFER (173), the file transfer slot and server.
 * 02 Nov 26 dm  S.96 M6: K_MASTERS (150) retired with the master-file copies (S.67); the number is not reused.
 * 28 Oct 26 dm  S.88: SD_USER_HOME (112), the SDEXT test of the effective user's home and a directory below it (the recovery store).
 * 28 Oct 26 dm  S.88 phase 2: K_SHOW_SAFE (151), the kernel's one rule for showing another session's text, for BASIC (PSTAT, PROFILER, HSM).
 * 27 Oct 26 dm  S.87 batch 16: K_KEEP_SELECT (107) is gone; the number stays reserved.
 * 19 Oct 26 dm  S.67: K_MASTERS (150), the master files (stage 1), and its op "refusal", the reason the last save of a master record was refused (stage 2).
 * 18 Oct 26 dm  S.66: K_SHARED_READ, K_SHARED_WRITE, K_SHARED_REF and K_SHARED_ONCE (128-131), the shared account's gates and lookup test.
 * 17 Oct 26 dm  S.65 slice 2b: SD_FILE_PRIVATE (111), the SDEXT private-file test.
 * 17 Oct 26 dm  S.65 slice 1: K_NET (127), the per-account NET gate for SDNet remote files.
 * 31 Dec 23 SD launch - prior history suppressed 
 * 28 Jul 24 mab SD_ENCRYPT_SODIUM encode types
 * 08 Aug 24 mab SDEXT keys for salt and key from password
 * 09 Aug 24 mab embedded python SDEXT keys
 * rev 0.9.0 Jan 25 mab SD_EUID_SET SD_EUID_RESTORE
 * rev 0.9-2 Mar 25 mab add sdext_pyobj direct control of python dictionary object
 * 29 Sep 26 dm  K_SET_LANGUAGE (38) retired: SD is English only
 *
 * END-HISTORY
 *
 * START-DESCRIPTION:
 *
 * END-DESCRIPTION
 *
 * START-CODE
 */

/* FLAGS argument to $INPUT */
#define IN_FIELD_MODE     0x0001
#define IN_UPCASE         0x0002
#define IN_DISPLAY        0x0010
#define IN_NOCRLF         0x0020
#define IN_NOLF           0x0040
#define IN_NOT_DATA       0x0080
#define IN_MASK           0x0100
#define IN_ERR_DISPLAYED  0x0200
#define IN_PASSWORD       0x0400
#define IN_TIMEOUT        0x0800
#define IN_THENELSE       0x1000

/* FILEINFO() function keys */
#define FL_OPEN            0
#define FL_VOCNAME         1
#define FL_PATH            2
#define FL_TYPE            3
   #define FL_TYPE_DH      3  /* DH file */
   #define FL_TYPE_DIR     4  /* Directory file */
   #define FL_TYPE_SEQ     5  /* Sequential file */
   #define FL_TYPE_NET     7  /* A file on another SD server (SDNet, S.65 slice 3d) */
   /* 6 was FL_TYPE_VFS - VFS scaffolding removed (plan G2).  A FILEINFO
      return value, never produced, so the number may be reused. */
#define FL_MODULUS         5
#define FL_MINMOD          6
#define FL_GRPSIZE         7
#define FL_LARGEREC        8
#define FL_MERGE           9
#define FL_SPLIT          10
#define FL_LOAD           11
#define FL_AK             13
#define FL_LINE           14
/* Values over 1000 are specific to Q_M */
#define FL_LOADBYTES    1000
#define FL_READONLY     1001
#define FL_TRIGGER      1002
#define FL_PHYSBYTES    1003
#define FL_VERSION      1004
#define FL_STATS_QUERY  1005
#define FL_SEQPOS       1006
#define FL_TRG_MODES    1007
#define FL_NOCASE       1008
#define FL_FILENO       1009
#define FL_JNL_FNO      1010
#define FL_AKPATH       1011
#define FL_ID           1012
#define FL_STATUS       1013
#define FL_MARK_MAPPING 1014
#define FL_RECORD_COUNT 1015
#define FL_PRI_BYTES    1016
#define FL_OVF_BYTES    1017
#define FL_NO_RESIZE    1018
#define FL_UPDATE       1019
#define FL_ENCRYPTED    1020
/* 17 Oct 26 dm (QM4 Fixes 62; owner's yes in chat): 1021 is the openQM FL$WHO, as the manual
   has it: the user numbers of the other sessions that hold this file open, a field mark
   between them, and null when there are none.  The caller is left out unless it has the file
   open through more than one file variable.  READ-ONLY, so it is in the 1000 block with the
   other queries and not with the 10000 actions.

   Until 17 Oct 26 1021 was FL_HOLDERS, the Windows port's text form ("12 (don), 14 (ann)"),
   which SD's own programs print in "cannot gain exclusive access" messages (10168).  That
   form stays, for those programs, at 1100: a number the manual does not use and is not
   likely to.  The Windows port still has the text form at 1021 until its agent follows.   */
#define FL_WHO          1021
#define FL_HOLDERS      1100
/* 12 Oct 26 dm - the openQM FILEINFO() keys above 1021, numbered as the openQM 4
   manual numbers them (1021 was the exception until 17 Oct 26, above).
   Mirrored in sdsys/syscom/keys.h.  Several have nothing to report in SD (no
   QMNet, no replication, no ECS, no distributed files) and answer as openQM
   does for a file without the feature.
   FL_COLLECTION was 1022, SD's own guess, on 13 Oct; the manual says 1035 and
   gives 1022 to FL_NETFILE.  It had not been released.                       */
#define FL_NETFILE      1022 /* QMNet file?                            */
#define FL_SEQTYPE      1023 /* Sequential file sub-type, below        */
#define FL_SEQTYPE_PORT  1
#define FL_SEQTYPE_CHDEV 2
#define FL_SEQTYPE_FIFO  3
#define FL_SEQTYPE_DRIVE 4
#define FL_REPLICATED   1024 /* Replication targets                    */
#define FL_NOMAP        1025 /* Directory file, id translation off?    */
#define FL_ECS          1026 /* Created in ECS mode?                   */
#define FL_ECS_MAP_NAME 1027 /* ECS map name                           */
#define FL_ENCODING     1028 /* Data encoding of a directory file      */
#define FL_LAST_PART    1029 /* Last part of a distributed file        */
#define FL_INDEX_SCAN   1030 /* Index scanning operations supported?   */
#define FL_SEQ_KEY      1031 /* Sequential record id                   */
#define FL_NON_TXN      1032 /* Opened NON.TRANSACTIONAL?              */
#define FL_SYNC         1033 /* Opened with SYNC?                      */
#define FL_ID_CASING    1034 /* "L" or "U" for forced id casing        */
#define FL_COLLECTION   1035 /* Data collection file?                  */
#define FL_OWNER        1036 /* Owner of the file (Windows only)       */
#define FL_TEMP         1037 /* Temporary file?                        */
#define FL_TXN_UPDATE   1038 /* Updated in the current transaction?    */
#define FL_LOCKS        1039 /* Locks the caller holds in this file    */
#define FL_CONSTRAINTS  1040 /* Data integrity constraints?            */

/* Values over 10000 are restricted */
#define FL_EXCLUSIVE   10000
#define FL_FLAGS       10001
#define FL_STATS_ON    10002
#define FL_STATS_OFF   10003
#define FL_STATS       10004
#define FL_SETRDONLY   10005


/* RECORDLOCKED() function return values */
#define LOCK_OTHER_FILELOCK  -3
#define LOCK_OTHER_READU     -2
#define LOCK_OTHER_READL     -1
#define LOCK_NO_LOCK          0
#define LOCK_MY_READL         1
#define LOCK_MY_READU         2
#define LOCK_MY_FILELOCK      3

/* KERNEL() function action keys.
   Not all apply to GPL version. GPL developers should use values over
   1000 to avoid clashes with change in the non-GPL source.           */
#define K_INTERNAL            0
#define K_SECURE              1
#define K_LPTRHIGH            2
#define K_LPTRWIDE            3
#define K_PAGINATE            4
#define K_FLAGS               5
#define K_DATE_FORMAT         6
#define K_CRTHIGH             7
#define K_CRTWIDE             8
#define K_SET_DATE            9
#define K_IS_PHANTOM         10
#define K_TERM_TYPE          11
#define K_USERNAME           12
#define K_DATE_CONV          13
#define K_PPID               14
#define K_USERS              15
#define K_CONFIG_DATA        16
#define K_LICENCE            17
#define K_INIPATH            18
#define K_MONITOR            19
#define K_FORCED_ACCOUNT     20
#define K_SDNET              21
#define K_CPROC_LEVEL        22
#define K_HELP               23
#define K_SUPPRESS_COMO      24
#define K_IS_SDAPISRVR       25
#define K_ADMINISTRATOR      26
#define K_FILESTATS          27
#define K_TTY                28
#define K_GET_OPTIONS        29
#define K_SET_OPTIONS        30
#define K_PRIVATE_CATALOGUE  31
#define K_SYS_ID             32
#define K_CLEANUP            33
#define K_OBJKEY             34
#define K_COMMAND_OPTIONS    35
#define K_CASE_SENSITIVE     36
#define K_PACKAGE_DATA       37
/* 38 was K_SET_LANGUAGE - retired 29 Sep 26, English only; do not reuse */
#define K_HSM                39
#define K_COLLATION          40
#define K_GET_SDNET_CONNECTIONS  41
#define K_JNL                42
#define K_INVALIDATE_OBJECT  43
#define K_MESSAGE            44
#define K_SET_EXIT_CAUSE     45
#define K_COLLATION_NAME     46
#define K_AK_COLLATION       47
#define K_EXIT_STATUS        48
#define K_CASE_MAP           49
#define K_AUTOLOGOUT         50
#define K_MAP_DIR_IDS        51
#define K_IN_GROUP           52
#define K_BREAK_HANDLER      53
#define K_SETUID             54
#define K_SETGID             55
#define K_RUNEXE             56
/* 11 Sep 26 dm - PORT_ADOPTION 13.  The Windows port's K_AUDIT, at the port's
   number: append a record to the audit trail.  57 is free here because the
   parity audit moved this tree's own 57-59 to 90-92 for exactly this key.    */
#define K_AUDIT              57
/* 14 Sep 26 dm - W.4 SCRAM phase 3.  The Windows port's K_SET_USERNAME and
   K_ASSUME_USER, at the port's numbers: after APISRVR's SCRAM proof succeeds,
   set the session user name and become that user.  Both $internal only; see
   op_kernel.c.  GPL.BP/INT$KEYS.H carries the same two numbers.             */
#define K_SET_USERNAME       60
#define K_ASSUME_USER        61
/* 18 Sep 26 dm - S.26, THE OWNER'S NIGHT RULING: the LOGIN itself must be
   sdsys.  kernel(K$LOGIN.UID, 'user') answers 1 when the kernel's audit
   loginuid - set once by PAM at login, inherited by every descendant,
   unwritable without root - belongs to the named user.  This tree's own key.
   GPL.BP/INT$KEYS.H carries the same number.
   06 Oct 26 dm - PAL-7 (parity audit): MOVED FROM 65 TO 91.  The Windows port
   uses 65 for K_OS_ELEVATED (and 58-59, 62-68), so one number meant two things
   across the ports: a program shipped byte for byte on both that called either
   would have silently asked the other's question.  Agreed with the Windows
   agent: it keeps 58-89 for kernel() keys, this tree 90-99 (K_REAL_USER 90 and
   K_LOGIN_UID 91 now sit together), 100-199 is the shared SDEXT range.  A key
   number is compiled into every BASIC program that calls KERNEL, so the binary
   and GPL.BP are one unit: install the commit, do not mix.                   */
#define K_LOGIN_UID          91
/* 22 Nov 26 dm - 86 is RESERVED for SD Core for Windows' K$CRED.OWN (its row 379: the session's own SD password through the SD service).
   Linux does not implement it - set_acc_password reaches sd-elevate cred-own through sudo - and does not give the number to anything
   else.  It is inside the 58-89 range that is Windows' by PAL-7 (above).                                                          */
/* 171 was K_LOGIN_MARK (S.101, the authenticator code) - retired 2 Nov 26 (S.106) with it; do not reuse */
/* 02 Nov 26 dm - S.102 stage 3 (Linux Core only).  kernel(K$JOB.MARK, 0) answers the name of the scheduled administrator job this process IS
   (systemd's cgroup sdcore-job-<name>.service, a root-owned /etc/sdcore/jobs.d/<name> whose command= is this session's own command line), or ''
   (sd_jobmark.c).  172: free in this tree and in the Windows tree.  GPL.BP/INT$KEYS.H carries the same number.                        */
#define K_JOB_MARK           172
/* 15 Nov 26 dm - S.242 stage 3 (file transfer over the ssh login).  kernel(K$XFER, 'op' {: @fm : ...}) from a $internal program: the slot a
   session opens with RECEIVE / SEND (open, close, state) and the transfer server's side of it (find, serve, refuse); sd_sftp.c k_xfer() has the
   arguments and answers.  173: free in this tree and in the Windows tree (checked 15 Nov).  GPL.BP/INT$KEYS.H carries the same number.  */
#define K_XFER               173
/* 2 Dec 26 dm - S.319 (parity/account-work-spec.md B1, Windows' K$OS.SDSYS.USER, the same number and name).  kernel(K$OS.SDSYS.USER, 0)
   answers 1 when THIS PROCESS was admitted to SDSYS as the administrator (the first time K_ADMINISTRATOR was set on by a $internal
   program: cproc's entry block, the API's SDSYS door, the install bootstrap), else 0.  Read-only: no argument is read and nothing
   clears it.  A LOGTO out of SDSYS now clears the flag; this key is what admits LOGTO SDSYS back, and what makes a LOGTO "the
   administrator's".  A phantom is a new process and starts with 0.  Until 2 Dec it was reserved here for Windows only.               */
#define K_OS_SDSYS_USER      174
/* 18 Nov 26 dm - S.267 (Linux Core).  kernel(K$SDSYS.LOCAL, 0) answers the Linux user behind this session when it is a listed user's ssh login
   from this computer (the audit login uid on /etc/sdcore/sdsys-local-ssh, logind's session scope and record: sshd, remote, a literal loopback
   address), or ''; kernel(K$SDSYS.LOCAL, 1) the reason word of the last ''; kernel(K$SDSYS.LOCAL, 'api' : @fm : user) 1 when the user is on
   /etc/sdcore/sdsys-local-api (sd_localsdsys.c).  175, NOT 174: 174 is SD Core for Windows' K_OS_SDSYS_USER (above).  GPL.BP/INT$KEYS.H
   carries the same number.                                                                                                              */
#define K_SDSYS_LOCAL        175
/* 18 Nov 26 dm - S.264.  kernel(K$OWN.ADDR, address): 1 when the address is one of this machine's own interface addresses
   (sd_ownaddr.c, getifaddrs, compared as bits), 0 when not, -1 when it is not an address or the interfaces could not be read.
   GPL.BP/INT$KEYS.H carries the same number.                                                                                    */
#define K_OWN_ADDR           176
/* 10 Sep 26 dm - PARITY AUDIT: 57-59 ARE THE WINDOWS PORT'S K_AUDIT, K_WINPATH
   AND K_WINPID (its keys.h), so these three - which the port does not have -
   move to 90-92, a block clear of the port's 0-64.  A key number is compiled
   into every BASIC program that calls KERNEL, so the same number meaning two
   things in the two systems is drift of the same kind as a message number.
   GPL.BP/INT$KEYS.H must carry the same three numbers.                        */
/* 90 was K_REAL_USER (PRE_RELEASE 20, the real person behind a sudo session) - the kernel stopped answering it with the
   teardown (S.26) and nothing asked it; the definition was removed 17 Nov 26 (S.62 P-1013, the owner's decision): do not reuse */
/* 18 Sep 26 dm - 91/92 (K_SH / K_OS_EXEC, the PRE_RELEASE 23 OS-access grants)
   are gone with the teardown (S.27): SH and OS.EXECUTE run at the account's
   own Linux permissions, and the kernel no longer carries those keys.
   06 Oct 26 dm - 91 is K_LOGIN_UID now (see above).                         */
/* 13 Oct 26 dm - THE TERMINAL'S OWN SIZE.  kernel(K$WINSIZE, '') answers the
   terminal's width, a field mark and its height, as the kernel last read them
   from the tty (TIOCGWINSZ, at start-up and again whenever the terminal is
   resized: SIGWINCH), or null when it has not been able to - no tty (a phantom,
   a pipe, the API) or a terminal that reports 0 by 0.  LOGIN keeps what the
   kernel read and no longer overrides it with terminfo's 120 by 36.  This
   tree's own key, in its own block; GPL.BP/INT$KEYS.H carries the same number. */
#define K_WINSIZE            92
/* 13 Oct 26 dm - S.63.  The per-account OS-access gates are back (the 18 Sep teardown, S.27, had taken
   them out with the tiers; the owner's correction of 13 Oct: the tiers were to go and the gates to stay,
   off by default, switched by SDSYS).  They were K_SH / K_OS_EXEC at 91 and 92 (PRE_RELEASE 23); 91 is
   K_LOGIN_UID now (06 Oct 26) and 92 is the screen library's K_WINSIZE on its branch, so they come back
   at 93 and 94.  GPL.BP/INT$KEYS.H must carry the same numbers.
     K_SH       the session may use SH and "!".  Set only from a $internal program, like K_ADMINISTRATOR.
     K_OS_EXEC  the session may use OS.EXECUTE and reach OS paths outside its own account.  Same rule.
     K_PATH_OK  the argument is a pathname; the answer is 1 if THIS ACCOUNT may open it - whoever asks.
                An $internal program (SED) is exempt from the gate itself, so it must ask on the user's
                behalf; it cannot be allowed to be the way round the gate.
     K_PATH_IN  (second sitting, 13 Oct) the argument is a directory, a field mark and a pathname; the
                answer is 1 if the pathname is inside that directory (realpath, so .. and links out do not
                count).  The geometry only: it does not ask the gate.  _VOC_REF uses it for a file reached
                through a Q-pointer into an account the user may enter.                                */
#define K_SH                 93
#define K_OS_EXEC            94
#define K_PATH_OK            95
#define K_PATH_IN            96
/* 14 Oct 26 dm - 1.2-0 sheet items 24, 29 and 38 (LISTU).  This tree's own block, 90-99; GPL.BP/INT$KEYS.H carries
   the same numbers.
     K_SET_ACCOUNT  the account the session is in, for the user table.  The argument is the account name, set only from
                    a $internal program (LOGIN, CPROC's logto, APISRVR, which own entry to an account), and the name
                    as it stands is returned.  K_USERS answers it as the ninth value of each user.
     K_USER_PEAK    the most user table cells in use at once since SD started (sysseg->users_peak).               */
#define K_SET_ACCOUNT        97
#define K_USER_PEAK          98
/* 14 Oct 26 dm - 1.2-0 sheet item 389 (INPUT var, length, fill).  The compiler cannot add an element to the stack of OP_INPUT /
   OP_INPUTAT without changing the kernel, APISRVR and the test for INPUT var, -1, so a fill string given in a program is handed to
   _INPUT / _INPUTAT through the kernel instead.
     K_INPUT_FILL_SET  the fill string the next INPUT or INPUT @ is to use (the compiler plants this call before it, and sets the
                       flag IN$FILL); the first three characters are kept.  Open to any program: it holds a string and nothing else.
     K_INPUT_FILL_GET  returns the fill string and forgets it, so that no later INPUT can see it.                            */
#define K_INPUT_FILL_SET     99
#define K_INPUT_FILL_GET     100
/* 14 Oct 26 dm - 1.2-0 sheet item 408 (INPUTNULL and INPUTTRAP).
     K_INPUT_NULL_SET  the INPUTNULL character: set it (the first character of the argument; null cancels), the old one returned.
                       It belongs to the process and CPROC cancels it at the command prompt, as the manual says.
     K_INPUT_NULL_GET  the INPUTNULL character now ("" for none).
     K_INPUT_TRAP_TEST called by _INPUTAT with the single character that was typed: if the program that executed the INPUT @ (the
                       caller of _INPUTAT) has an INPUTTRAP that names it, that program's itrap_hit is set to the number of the label
                       (the last one if there are more characters than labels) and 1 is returned, else 0.
     K_INPUT_TRAP_HIT  called by the stub that the INPUTTRAP statement compiles: the label number of the trap just taken, and forgets it. */
#define K_INPUT_NULL_SET     101
#define K_INPUT_NULL_GET     102
#define K_INPUT_TRAP_TEST    103
#define K_INPUT_TRAP_HIT     104
/* 15 Oct 26 dm - QM4 gaps Q-18, SYSTEM(1088).
     K_MAXMIN_POS_SET  _MAXIMUM and _MINIMUM leave the position of the element they found: field, value and subvalue numbers
                       joined by value marks, a null string if there was none.  SYSTEM(1088) gives it back.  The process's own. */
#define K_MAXMIN_POS_SET     105
/* 15 Oct 26 dm - QM4 gaps Q-8.
     K_PID_ALIVE       1 if the process with this id exists (a process of another user counts), 0 if it does not. */
#define K_PID_ALIVE          106
/* 107 was K_KEEP_SELECT (the KEEP.SELECT statement, removed 27 Oct 26, S.87 batch 16): the number stays reserved. */
/* 15 Oct 26 dm - QM4 gaps Q-8, COMMAND.LOGGING (the per-process form).
     K_CMDLOG          1 starts logging this process's commands, 0 stops, -1 only asks.  The pathname of the log comes back
                       when logging is on after the call, a null string when it is off or could not be started (the file
                       is made mode 0600, owned by the caller, and a symbolic link in its place refuses it).  The log is
                       clog.<user number>.log in the account directory; TEMPDIR is not used (it is /tmp unless sd.conf
                       says otherwise, a directory anyone can write to).
     K_CMDLOG_WRITE    "origin<field mark>command": one line is added to the log if logging is on, and nothing otherwise.
                       The line is tab separated: epoch value, user number, login name, origin, command.                  */
#define K_CMDLOG             108
#define K_CMDLOG_WRITE       109
/* 15 Oct 26 dm - QM4 gaps Q-8 (PHANTOM GROUP, sheet 427 and 433).
     K_GROUP_PHANTOM   the user number of a phantom this process has started: it is marked as grouped with this process and is
                       logged out when this process ends.  1 if it was marked, 0 if the number is not one of this process's
                       phantoms.  SYSTEM(1073) lists the grouped ones; K_USERS reports the mark as USR_GROUPED in the flags. */
#define K_GROUP_PHANTOM      110
/* 111 was K_FORM_QUEUE (SP.ASSIGN's form queues, removed 27 Oct 26, S.87 batch 14): the number stays reserved. */
/* 15 Oct 26 dm - QM4 gaps Q-8 (FSTAT.USER).
     K_USER_STATS      the file activity counts of one user (the number) or of every user (0): a field for each, the user number,
                       then opens, reads, writes, deletes, clears, selects, AK reads, AK writes, AK deletes, splits, merges and
                       the sdtime() the counts started at, as values, and the login name last. */
#define K_USER_STATS         112
/* 15 Oct 26 dm - QM4 gaps Q-16 and sheet 442 (NON.DURABLE.TXN, QMTxn mode 4).
     K_NON_DURABLE_TXN 1 makes the next COMMIT of this process non-durable: if the transaction is nested in another, its cached
                       updates and its locks go to the parent instead of to the files.  The COMMIT clears it, used or not.
                       A program compiled with $MODE NON.DURABLE.TXN sets it before each COMMIT. */
#define K_NON_DURABLE_TXN    113
/* 16 Oct 26 dm - QM4 gaps (PHANTOM USER n and the PHANTOMS parameter).
     K_PHANTOM_USER    n: the next phantom() of this process is to be user number n, and no other.  The number has to be one of
                       those the PHANTOMS parameter keeps and not be in use, or phantom() returns 0.  0 cancels.  phantom() clears
                       it, made or not.  Returns 1. */
#define K_PHANTOM_USER       114
/* 26 Oct 26 dm - W.11 F10 (the start-up records of a phantom are written to $ipc, a file every SD user's process may write).
     K_PHANTOM_NONCE   'S' followed by 16 to 64 characters of the base64 alphabet: the secret the next phantom() of this process is to
                       give the new process (in its environment, SD_PHANTOM_NONCE, which only the same operating-system user can read).
                       Returns 1, or 0 and nothing staged if the text is not of that shape.  phantom() clears it, made or not.
                       'G' answers the secret THIS process was started with, or the null string when it was not started by a phantom()
                       that gave one (the environment variable is removed when the process starts, so nothing it runs inherits it). */
#define K_PHANTOM_NONCE      144
/* 16 Oct 26 dm - QM4 gaps (LOCK.TRACER).
     K_LOCK_TRACE      1 starts lock tracing, 0 stops it, -1 only asks.  Starting (administrator only) makes an empty file
                       locktrace in the system directory, mode 0620; every lock taken or let go after that is added to it by
                       lock_trace() in op_lock.c.  Returns the state after the call, -1 if the caller may not change it or the
                       file could not be made. */
#define K_LOCK_TRACE         115
/* 16 Oct 26 dm - QM4 gaps (PROFILER).
     K_PROFILER        n > 0 starts the application event profiler in this process, logging the events whose PROF_x bits are in n (and
                       emptying the table); 0 stops it, leaving what was found; -1 asks which are being logged; -2 returns what was
                       found (see profiler.c).  Returns the events being logged, or the table.
     K_PROFILER_USER   user * 4096 + 2048 + n starts it in another process, user * 4096 alone stops it and has that process
                       write its table to the $ipc record F<user>.  The administrator only.  Returns 1 if the process was found,
                       0 if not, -1 if the caller may not. */
/* 16 Oct 26 dm - QM4 gap 22 (the SD.ACCOUNTS gate).  K_SD_ACCOUNTS: like K_OS_EXEC, 1 / 0 sets (only from a $internal program),
   -1 asks; the session may reach any file under the directory of an account its user could LOGTO, except that account's VOC.
   GPL.BP/INT$KEYS.H carries the same number. */
#define K_SD_ACCOUNTS        118
/* 16 Oct 26 dm - QM4 Fixes item 30 (LOGTO ... RESET ALL).  K_RESET_ALL with a command: keep it, cast off every programme and
   stacked command processor and return to the bottom one (k_exit_cause K_RESET_ALL_EXIT), which takes the command back with a
   null argument and runs it.  Returns 1 when accepted, 0 when refused (an API server has no bottom command processor to go
   back to).  With a null argument it returns the kept command, or the null string, and forgets it. */
#define K_RESET_ALL          119
/* 16 Oct 26 dm - QM4 Fixes item 484.  K_CLASS_MAIN with 1: the next k_call() may run a class module through its MAIN subroutine
   (kernel.c, class_main_ok).  CPROC sets it just before it calls a catalogued command; op_run() and op_chain() set it themselves.
   Used by that one call whatever becomes of it. */
#define K_CLASS_MAIN         120
/* 17 Oct 26 dm - S.64 (the edit gates, owner's request of 17 Oct).  K_VOC_EDIT, K_BP_EDIT and K_DICT_EDIT: like K_SD_ACCOUNTS, 1 / 0
   sets (only from a $internal program), -1 asks; may the session save changes to a VOC, to a program file (source or object code, and
   BASIC / CATALOG), to a dictionary.  Loaded at SIGN-ON only (LOGIN, the API server), never by LOGTO.  The administrator is never
   refused whatever they say.
     K_EDIT_OK    the argument is the pathname of an open file (FILEINFO(f, FL$PATH)); the answer is 1 if THIS SESSION may save a change to
                  it - the file is none of the three kinds, or the gate for its kind is on, or the session is the administrator.  It
                  does not matter who asks: a $internal program (exempt from the test in op_dio3.c, as it has to be to do its work)
                  that writes a file the USER named asks here first, as K_PATH_OK is asked.
     K_EDIT_KIND  the same argument; 0 the file is none of them, 1 a VOC, 2 a dictionary, 3 a program file.  For the message.
   GPL.BP/INT$KEYS.H carries the same numbers. */
#define K_VOC_EDIT           121
#define K_BP_EDIT            122
#define K_DICT_EDIT          123
#define K_EDIT_OK            124
#define K_EDIT_KIND          125
/*   K_EDIT_OS_OK the argument is an OPERATING SYSTEM pathname that the caller is about to write, create, delete or copy into (OSCOPY,
                  a print file): 1 if no component of it below the account's directory names a VOC, a dictionary or a program file
                  that THIS SESSION may not change (op_sh.c edit_os_path_refusal).  Not asked for reading. */
#define K_EDIT_OS_OK         126
/* 17 Oct 26 dm - S.65 slice 1 (SDNet, the NET gate).  K_NET: like K_SD_ACCOUNTS, 1 / 0 sets (only from a $internal program), -1 asks;
   may the session open a file on another SD server.  ACCOUNT-SCOPED: loaded at sign-on (LOGIN), at LOGTO (CPROC, restored when LOGTO
   returns) and by the API server, as K_SD_ACCOUNTS is.  The administrator is never refused.  The gate takes effect for the remote-file
   slices that follow and does nothing yet.  GPL.BP/INT$KEYS.H carries the same number. */
#define K_NET                127
/* 18 Oct 26 dm - S.66 (the shared account).  K_SHARED_READ and K_SHARED_WRITE: like K_NET, 1 / 0 sets (only from a $internal program,
   n >= 0), -1 asks; the answer is the bit as 1 / 0.  ACCOUNT-SCOPED: loaded at sign-on (LOGIN), at LOGTO (CPROC, restored when LOGTO returns)
   and by the API server.  Each touches its own bit of the gates word and nothing else (not net_close_all).  shared.read is tested by the
   BASIC lookup at OPEN (GPL.BP/_VOC_REF, !SHARED_REF); shared.write by the kernel at every write to a file inside the shared account's
   directory (op_sh.c edit_refusal_for_canon); the administrator is never refused.
     K_SHARED_REF  the argument is  pathname <FM> fno <FM> catname  (FM = char 254): 1 if that F-pointer target is acceptable as a file of
                   the shared account that other accounts may open by name (op_sh.c shared_ref_ok), else 0.  Reads only; any $internal caller.
     K_SHARED_ONCE the argument is a file name: 1 the first time THIS PROCESS is asked about that name (case aside), 0 afterwards, so that the
                   audit line is written once per name per session.  64 names are remembered; when full it answers 1.
   GPL.BP/INT$KEYS.H carries the same numbers.  Linux only: Windows defines no kernel key above 117. */
#define K_SHARED_READ        128
#define K_SHARED_WRITE       129
#define K_SHARED_REF         130
#define K_SHARED_ONCE        131
#define K_PROFILER           116
#define K_PROFILER_USER      117
/* 150 was K_MASTERS (S.67, the master-file copies) - retired 2 Nov 26 (S.96 M6) with masters.c; do not reuse */
/* 28 Oct 26 dm - S.88 phase 2 (the readers of $IPC).  K_SHOW_SAFE: the argument is any text; the answer is that text with every byte of
   THE ONE RULE (op_lock.c show_unsafe_byte(): 0-31, 127, 128-159, 248-255) made '?', the same length.  It reads and changes nothing else and
   any program may ask.  It is how a BASIC program that prints another session's text (PSTAT, PROFILER DISPLAY, HSM USER n, which print the
   $IPC records S<n>, F<n> and H<n>, and $IPC is writable by every SD user) applies the kernel's rule instead of a copy of it.  Number 151,
   next to K_MASTERS.  GPL.BP/INT$KEYS.H carries the same number.  Linux only. */
#define K_SHOW_SAFE          151

/* 23 Oct 26 dm - S.69 step 2 (the in-SD AI helper, op_ai.c).  Linux only; Windows defines nothing here.  Only a $internal program may call them (anything else is answered
   ERR, internal).  The argument of K_AI_START is  system <FM> maxtokens <FM> prompt ; the answers are strings, described at the head of op_ai.c.  K_AI_START writes the
   audit line itself, before it connects.  GPL.BP/INT$KEYS.H carries the same numbers. */
#define K_AI_START           160
#define K_AI_POLL            161
#define K_AI_CANCEL          162
#define K_AI_STATUS          163

/* 31 Oct 26 dm - S.94 (gpmmouse.c).  K_GPM: the Linux console's mouse, through the gpm daemon.  The argument is 1 (connect for this session's console and have the daemon's reports
   read as xterm mouse reports; the answer is 1 if connected, 0 if this is not a text console or no daemon answers), 0 (disconnect) or 2 (is it connected).  Any program may ask: it only
   changes where mouse input comes from, and it connects nothing for a session that is not on a text console.  $SL_MOUSE asks it with the escape sequences that switch an xterm's
   mouse reporting on and off.  Linux only: Windows has no text console of this kind and defines nothing here.  GPL.BP/INT$KEYS.H carries the same number. */
#define K_GPM                170

/* PTERM() function action keys */
#define PT_BREAK              1
/* 2 was PT_INVERT (case inversion, removed 27 Oct 26, S.87): the number stays reserved. */
#define PT_BRKCH              3
#define PT_ONEWLINE           4
#define PT_INEWLINE           5
#define PT_BINARY_IN          6
#define PT_BINARY_OUT         7
#define PT_TELNET             8
#define PT_MARK               9  /* 12 Oct 26 (openQM item 155): ctrl-\ ctrl-] ctrl-^ type SM VM FM */
#define PT_ERASE             10  /* INPUT's erase key: 0 as the terminal type and PAL-21 say, 1-255 that one, 256 none */
#define PT_CTRL_FILTER       11  /* Discard control characters in INPUT and INPUT@ (per command processor level) */

/* SELECTINFO() function keys */
#define SL_ACTIVE       1
#define SL_COUNT        3

/* OSPATH() */
#define OS_PATHNAME     0  /* Test if valid filename */
#define OS_FILENAME     1  /* Test if valid pathname */
#define OS_EXISTS       2  /* Test if file exists */
#define OS_UNIQUE       3  /* Make a unique file name */
#define OS_FULLPATH     4  /* Return full DOS file name */
#define OS_DELETE       5  /* Delete file */
#define OS_CWD          6  /* Get current working directory */
#define OS_DTM          7  /* Get date/time modified */
#define OS_FLUSH_CACHE  8  /* Flush DH file cache */
#define OS_CD           9  /* Change working directory */
#define OS_MAPPED_NAME 10  /* Map a directory file name */
#define OS_OPEN        11  /* Check if file is open by pathanme */
#define OS_DIR         12  /* Return content of directory */
#define OS_MKDIR       13  /* Create a directory */
#define OS_MKPATH      14  /* Create a directory path */
#define OS_OWNER       15  /* Name of the user who owns the path (16 Oct 26, DIR_DICT's OWNER item); the number if the user has no name */
/* 12 Oct 26 dm - the openQM 4 manual's key 20.  SD's other OS_ numbers are the older
   scheme (the manual's OS$OPEN is 6, SD's is 11), so only numbers that clash with none
   of them are taken from the manual.  OS$FULLPATHX (9 in the manual, where SD's is
   OS_CD) is OS_FULLPATH under another name: SD keeps the case on Linux.            */
#define OS_INFO        20  /* Information in the form of the STATUS statement's array */
/* 20240225 mab add CHOWN to OSPATH                       */
#define OS_CHOWN      100  /* change file / dir ownership */

/* @functions */
#define IT_CS          -1  /* Clear screen */
#define IT_CAH         -2  /* Cursor home */
#define IT_CLEOS       -3  /* Clear to end of screen */
#define IT_CLEOL       -4  /* Clear to end of line */
#define IT_SBLINK      -5  /* Start flashing text */
#define IT_EBLINK      -6  /* End flashing text */
#define IT_CUB         -9  /* Backspace one char (or count in arg 2) */
#define IT_CUU        -10  /* Cursor up one line (or count in arg 2) */
#define IT_SHALF      -11  /* Start half brightness */
#define IT_EHALF      -12  /* End half brightness */
#define IT_SREV       -13  /* Start reverse video */
#define IT_EREV       -14  /* End reverse video */
#define IT_SUL        -15  /* Start underline */
#define IT_EUL        -16  /* End underline */
#define IT_IL         -17  /* Insert line (or as count in arg 2) */
#define IT_DL         -18  /* Delete line (or as count in arg 2) */
#define IT_ICH        -19  /* Insert character (or as count in arg 2) */
#define IT_DCH        -22  /* Delete character (or as count in arg 2) */
#define IT_AUXON      -23  /* Auxillary print mode on */
#define IT_AUXOFF     -24  /* Auxillary print mode off */
#define IT_E80        -29  /* Set 80 character wide mode */
#define IT_E132       -30  /* Set 132 character wide mode */
#define IT_RIC        -31  /* Reset inhibit cursor */
#define IT_SIC        -32  /* Set inhibit cursor */
#define IT_CUD        -33  /* Cursor down one line (or as count in arg 2) */
#define IT_CUF        -34  /* Cursor right one column (or as count in arg 2) */
#define IT_FGC        -37  /* Set foreground colour */
#define IT_BGC        -38  /* Set background colour */
#define IT_SLT        -54  /* Set line truncate */
#define IT_RLT        -55  /* Reset line truncate */
#define IT_SBOLD      -58  /* Start bold */
#define IT_EBOLD      -59  /* End bold */
#define IT_PAGINATE   -79  /* Turn on screen pagination */
#define IT_NCOMO      -80  /* Suppress como output */
#define IT_COMO       -81  /* Enable como output */
#define IT_ACMD       -108 /* Asynchronous command prefix */
#define IT_SCMD       -109 /* Synchronous command prefix */
#define IT_SCREEN     -256 /* Set screen shape (Q_M_Console/Q_M_Term)*/

/* Colours for AT_FGC and AT_BGC */
#define AT_BLACK                 0
#define AT_BLUE                  1
#define AT_GREEN                 2
#define AT_CYAN                  3
#define AT_RED                   4
#define AT_MAGENTA               5
#define AT_BROWN                 6
#define AT_WHITE                 7
#define AT_GREY                  8
#define AT_BRIGHT_BLUE           9
#define AT_BRIGHT_GREEN         10
#define AT_BRIGHT_CYAN          11
#define AT_BRIGHT_RED           12
#define AT_BRIGHT_MAGENTA       13
#define AT_YELLOW               14
#define AT_BRIGHT_WHITE         15

/* PRINTER.SETTING() function action keys [THIS FUNCITON IS OBSOLETE] */
#define LPTR_WIDTH               1
#define LPTR_LINES               2
#define LPTR_TOP_MARGIN          3
#define LPTR_BOTTOM_MARGIN       4
#define LPTR_LEFT_MARGIN         5
#define LPTR_DATA_LINES          6
#define LPTR_HEADING_LINES       7
#define LPTR_FOOTING_LINES       8
#define LPTR_MODE                9
#define LPTR_NAME               10
#define LPTR_FLAGS              11
#define LPTR_LINE_NO            12
#define LPTR_PAGE_NO            13
#define LPTR_LINES_LEFT         14
#define LPTR_COPIES             15
#define LPTR_BANNER             16

/* GETPU() and SETPU mode keys */
#define PU_DEFINED               0
#define PU_MODE                  1
#define PU_WIDTH                 2
#define PU_LENGTH                3
#define PU_TOPMARGIN             4
#define PU_BOTMARGIN             5
#define PU_LEFTMARGIN            6
#define PU_SPOOLFLAGS            7
#define PU_FORM                  9
#define PU_BANNER               10
#define PU_LOCATION             11
#define PU_COPIES               12
#define PU_PAGENUMBER           15
#define PU_LINESLEFT          1002
#define PU_HEADERLINES        1003
#define PU_FOOTERLINES        1004
#define PU_DATALINES          1005
#define PU_OPTIONS            1006
#define PU_PREFIX             1007
#define PU_SPOOLER            1008
#define PU_OVERLAY            1009
#define PU_CPI                1010
#define PU_PAPER_SIZE         1011
#define PU_LPI                1012
#define PU_WEIGHT             1013
#define PU_SYMBOL_SET         1014
#define PU_STYLE              1015
#define PU_NEWLINE            1016
#define PU_PRINTER_NAME       1017
#define PU_FILE_NAME          1018
#define PU_SEQNO              1019
/* 12 Oct 26 dm - the openQM 4 manual's GETPU() keys 1020 to 1025 (read only) */
/* 1020 was PU_FORM_QUEUE (form queues, removed 27 Oct 26, S.87 batch 14): the number stays reserved. */
#define PU_FORM_FEED          1021  /* The form feed string of this print unit */
#define PU_ENCODING           1022  /* Character encoding: SD is English only, null */
#define PU_FONT               1023  /* Font name: not used, null */
#define PU_PATHNAME           1024  /* Pathname of the output file, null when there is none open */
#define PU_FONT_SIZE          1025  /* GDI mode font size: not used, 0 */
#define PU_LINENO             2000

/* SETNLS key values */

#define NLS_CURRENCY             1
#define NLS_THOUSANDS            2
#define NLS_DECIMAL              3

/* SOCKET.INFO() and SET.SOCKET.MODE() keys */
#define SKT_INFO_OPEN            0    /* Is this a socket variable? */
#define SKT_INFO_TYPE            1    /* What sort of socket is this? */
#define SKT_INFO_TYPE_SERVER    1    /* From CREATE.SERVER.SOCKET() */
#define SKT_INFO_TYPE_INCOMING  2    /* From ACCEPT.SOCKET.CONNECTION() */
#define SKT_INFO_TYPE_OUTGOING  3    /* From OPEN.SOCKET() */
#define SKT_INFO_PORT            2    /* Port number */
#define SKT_INFO_IP_ADDR         3    /* IP address */
#define SKT_INFO_BLOCKING        4    /* Blocking mode? */
#define SKT_INFO_NO_DELAY        5    /* Nagle algorithm disabled? */
#define SKT_INFO_KEEP_ALIVE      6    /* Keep alive enabled? */
#define SKT_INFO_FAMILY		 7    /* Socket address family */
#define SKT_INFO_FAMILY_IPV4     1    /* Socket address family IPV4 */
#define SKT_INFO_FAMILY_IPV6     2    /* Socket address family IPV6 */
/* 15 Sep 26 dm - S.19.  OPEN.SOCKET flag: TLS 1.3 client, no certificate
   check - for !sdclient, whose SCRAM login binds to the session.  And the
   SOCKET.INFO key that returns that login's c= value ("" without TLS).
   Mirrored in sdsys/syscom/keys.h. */
#define SKT_TLS                  0x01000000
#define SKT_INFO_TLS_CBIND       8    /* SCRAM c= for this TLS session */
/* 15 Oct 26 dm - QM4 gaps Q-5, SELECT.SOCKET().  The key (SD's own number: openQM's list does not give one) and the events
   a program can watch for.  Mirrored in sdsys/syscom/keys.h. */
#define SKT_INFO_EVENTS          9    /* Events to watch (SET.SOCKET.MODE) / events last found (SOCKET.INFO) */
#define SKT_INFO_TRACE          10    /* 15 Oct 26 dm - SET.SOCKET.MODE: the pathname of a log of the data sent and received; null turns it off */
/* 17 Oct 26 dm - S.65 slice 2.  SOCKET.INFO only: the SHA-256 of the SubjectPublicKeyInfo of the certificate the server of a socket opened with
   SKT$TLS presented, as 64 lower case hex digits; "" for any other socket.  What a server definition pins.  Mirrored in sdsys/syscom/keys.h. */
#define SKT_INFO_TLS_SPKI       11
#define SKT_READ_EVENT           1    /* Data can be read, or a connection is waiting on a server socket, or it was closed */
#define SKT_WRITE_EVENT          2    /* Data can be sent */
#define SKT_EXCEPTION_EVENT      4    /* An exception condition */

/* JPARSE() and JBUILD() modes (13 Oct 26, data collections).  Mirrored in
   sdsys/syscom/keys.h; the values are SD's own - openQM names them only. */
#define JP_NULL                  1    /* A JSON null is read as a null string */
#define JP_UNQUOTED_NAME         2    /* Element names may be unquoted */
#define JB_INVALID               1    /* A value JSON cannot hold is saved as null */
#define JB_NULL                  2    /* A null string is saved as null */
#define JB_NUM                   4    /* A string that is a number is saved as one */
#define JB_SQUOTE_NAME           8    /* Names in single quotes */
#define JB_NOQUOTE_NAME          16   /* Names with no quotes */
#define JB_SQUOTE_VALUE          32   /* String values in single quotes */
#define JB_NOQUOTE_VALUE         64   /* String values with no quotes */
#define JB_PRETTY                128  /* SD's own: one element to a line, indented (used by CT) */

/* CSVPARSE() and CSVBUILD() modes (20 Oct 26, the CSV / JSON / XML task).  Mirrored in sdsys/syscom/keys.h; SD's own values. */
#define CSV_HEADER               1    /* First row names the columns (CSVPARSE); a header row is written (CSVBUILD) */
#define CSV_NUMBER               2    /* CSVPARSE: a field that is a number becomes one */
#define CSV_DYNAMIC              4    /* A dynamic array (rows by field mark, fields by value mark) in place of a data collection */
#define CSV_KEEPBLANK            8    /* CSVPARSE: a blank line is a row of one empty field, not skipped */
#define CSV_NOHEADER             16   /* CSVBUILD: no header row, even for rows that are named */
#define CSV_CRLF                 32   /* CSVBUILD: lines end with carriage return and line feed */
#define CSV_QUOTE2               64   /* CSVBUILD: enclose every field that is not a number (CSV.MODE 2) */
#define CSV_QUOTE3               128  /* CSVBUILD: enclose every field (CSV.MODE 3) */

/* XPARSE() and XBUILD() modes (20 Oct 26, the CSV / JSON / XML task).  Mirrored in sdsys/syscom/keys.h; SD's own values. */
#define XML_TRIM                 1    /* XPARSE: white space taken off both ends of the text of an element */
#define XML_DECL                 1    /* XBUILD: the XML declaration first */
#define XML_PRETTY               2    /* XBUILD: one element to a line, indented */
#define XML_NOCHECK              4    /* XBUILD: a prefix need not have been declared by an xmlns attribute */

/* OBJINFO() keys */
#define OI_ISOBJ      0  /* Is descriptor an object */
#define OI_CLASS      1  /* Class name */

/* FCONTROL() keys */
#define FC_SET_JNL_FNO           1    /* Set jnl_fno in file header */
#define FC_KILL_JNL              2    /* Disable journalling on open file */
#define FC_SET_AKPATH            3    /* Set akpath eleent of file header */
#define FC_NON_TXN               4    /* Set open file as non-transactional */
#define FC_SPLIT_MERGE           5    /* Force split/merge */
#define FC_NO_RESIZE             6    /* Set DHF_NO_RESIZE flag */
#define FC_SET_SEQ_KEY           8    /* Set the next id of WRITE ... CREATING.SEQKEY (hashed files; 15 Oct 26) */
#define FC_GET_SEQ_KEY           9    /* Take the next such id (null string if the file is not a hashed file) */
#define FC_SET_MODE              7    /* Set the permission bits of a record of a directory file: "id<FM>ooo" (15 Oct 26, Q-8) */
#define FC_NET_ADMIN            10    /* 21 Oct 26, S.73 item 3: run a server verb on the open remote file: "operation<FM>words"; the result is what it printed */
#define FC_NET_CREATE           11    /* ... CREATE.FILE on a server, no file yet: "server<FM>words"; the file variable is any local one */

/* SD_ENCRYPT_SODIUM encryption decryption  */
#define SD_EncodeHX     201  /* encode passed string as Hex String */
#define SD_Encode64     202  /* encode as Base64 */

/* Key Codes for op_sdext     */
#define SDEXT_TestIt   1  /* Function Test */
#define SD_SALT      100  /* sd_encrypt_sodium sd_salt function */
#define SD_KEYFROMPW 101  /* sd_encrypt_sodium sd_KeyFromPW function */
#define SD_EUID_SET     102  /* set current process's euid egid to that of user */
#define SD_EUID_RESTORE 103  /* set current process's euid egid to what it was on entry to sd */
/* 14 Sep 26 dm - SCRAM-SHA-256 primitives for the API login, at the Windows
   port's numbers (W.4 phase 1).  Mirrored in sdsys/syscom/keys.h, which
   nothing cross-checks - an unmatched key compiles in BASIC as an unassigned
   variable and calls SDEXT with a null key.  Every binary value is base64. */
#define SD_SHA256       104  /* sd_scram sha256, 1 arg */
#define SD_HMACSHA256   105  /* sd_scram hmac-sha256: base64 key, TEXT msg */
#define SD_PBKDF2       106  /* sd_scram pbkdf2, 4 args: pw, salt, iter, len */
#define SD_RANDBYTES    107  /* sd_scram random bytes, 1 arg: count */
#define SD_XORBYTES     108  /* sd_scram xor, 2 args, equal lengths */
#define SD_CTEQUAL      109  /* sd_scram constant-time compare, 2 args */
/* 15 Sep 26 dm - S.19.  The SCRAM c= value this API session must carry:
   base64("p=tls-exporter,," + RFC 9266 binding), or "" when the session is
   not TLS (a local pipe connection).  A new number; the Windows port takes
   the same one when it adopts TLS (RELEASE_1.1 41).  No arguments. */
#define SD_TLS_CBIND    110  /* sd_tlssrv channel binding, 0 args */
/* 17 Oct 26 dm - S.65 slice 2b.  Is a path a file or directory only the running
   user can touch (lstat, owner, no 077 bits, a file's parent directory too)?
   Args: path, FILE or DIR.  Answers "1" or "0"; every failure is "0".  Mirrored
   in sdsys/syscom/keys.h. */
#define SD_FILE_PRIVATE 111  /* op_sdext private-file test, 2 args: path, FILE|DIR */
/* 28 Oct 26 dm - S.88 (the recovery store in the person's home).  The effective user's home from the password database, and a
   directory below it, trusted only when every step is a real directory of that user's that group and other cannot write.  One
   argument: the path relative to the home ('' the home).  Answers the absolute path, or '' on every failure.  Mirrored in
   sdsys/syscom/keys.h.  112 is free on both ports (the Windows block is 130-139). */
#define SD_USER_HOME    112  /* op_sdext the user's home (+ a trusted directory below it), 1 arg: relative path */
/* 18 Oct 26 dm - encryption layer 3.  The process-held key ring of the XE conversion (sd_keyring.c).  A number well clear of the
   neighbours, since the parallel S.6x work takes the next free ones; the Windows port takes the same one when it adopts the ring.
   Args: the operation in lower case, then "set": name, base64 key (answers the key id as 8 hex digits); "clear": name or * for all
   (answers how many keys went); "list": none (answers one field per key: name, key id and 1 if it is the one new values are
   encrypted with, value-mark separated).  Mirrored in sdsys/syscom/keys.h. */
#define SD_KEYRING      120  /* sd_keyring key ring: set, clear, list */

/* embedded python  */
/* py  object types */
#define  SD_Obj_Unkn         0  /* Unknown python object type */
#define  SD_Obj_Str          1  /* String (Unicode) python object type */
#define  SD_Obj_List         2  /* List python object type */
#define  SD_Obj_Dict         3  /* Dictionary  python object type */
#define  SD_Obj_Long         4  /* Long (int)  python object type */
#define  SD_Obj_Float        5  /* Float (floating point)  python object type */


#define  SD_PyInit        2000  /* initialize the python interpreter   */
#define  SD_PyFinal       2001  /* Finalize the python interpreter   */
#define  SD_IsPyInit      2002  /* Is python interpreter initialized   */
#define  SD_PyRunStr      2010  /* Take the string in qmBasic variable VAL and run in python interpreter   */
#define  SD_PyRunFile     2011  /* Take the file and path defined in qmBasic variable VAL and run in python interpreter   */
#define  SD_PyGetAtt      2100  /* Return the (string) value of python attribute defined in qmBasic variable VAL   */

#define  SD_PyDictCrte    2200  /* Creaete new dictionary for sd */
#define  SD_PyDictClr     2201  /* Clear  dictionary Keys and Values, (Name remains in global dictionary) for sd */
#define  SD_PyDictVset    2202  /* set dictionary key : value    */
#define  SD_PyDictVget    2203  /* get value of dictionary item key   */
#define  SD_PyDictIDel    2204  /* delete item (key / value) from dictionary */
#define  SD_PyDictKeys    2205  /* get dictionay keys as fld mrk  separated string */
#define  SD_PyDictValues  2206  /* get dictionay values as fld mrk separated string */

#define SD_PYStrSet       2210  /* create and or set string */
#define SD_PYStrGet       2211  /* Get string */

#define SD_PYDelObj       2215  /* Delete Python Object */
#define SD_PyObjLen       2216  /* get object length (return SD_INT_OVERFLW  err overflow > 32bits)*/
#define SD_PyObjType      2217  /* get object type*/

#define SD_PyListCrte     2220  /* create list object */
#define SD_PyListGet      2221  /* get list items as fld mrk separated string */
#define SD_PyListAppd     2222  /* append object to list     */
#define SD_PyListClr      2223  /* clear list object   */
/* END-CODE */
