/* OP_KERNEL.C
 * Kernel opcodes.
 * Copyright (c) 2007 Ladybridge Systems, All Rights Reserved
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
 * 02 Dec 26 dm  S.319: K_OS_SDSYS_USER (174), the mark of a process admitted to SDSYS; K_SH / K_OS_EXEC cannot be set on in a sdsys-OS-user process without the flag (P1).
 * 18 Nov 26 dm  S.264: K_OWN_ADDR (176) - is an address one of this machine's own (sd_ownaddr.c)?
 * 18 Nov 26 dm  S.267: K_SDSYS_LOCAL (175) - a listed user's ssh login from this computer reaching SDSYS, and the local API list (sd_localsdsys.c).
 * 17 Nov 26 dm  S.62 P-4608: a phantom child whose exec of bin/sd fails (or whose path is too long) writes why to the error log.
 * 14 Nov 26 dm  S.241: a phantom gives back a pipe its parent session held on fds 0-2 (release_pipe_fds(), sysseg.c).
 * 14 Nov 26 dm  LOCK.TRACER's group change and a phantom's daemon() are tested; a failure goes to the error log.
 * 15 Nov 26 dm  S.242 stage 3: K_XFER (173), the file transfer slot and server (sd_sftp.c k_xfer()).
 * 02 Nov 26 dm  S.96 M6: the master-file copies (S.67) are retired; the K_MASTERS (150) case is gone with masters.c.  The number is not reused.
 * 02 Nov 26 dm  S.102 stage 3: K_JOB_MARK (172) - the scheduled administrator job this process is (sd_jobmark.c), kept for the audit trail.
 * 02 Nov 26 dm  S.106: K_LOGIN_MARK (171) and its helpers are gone with the authenticator code (S.101 stage B); the number is not reused.
 * 28 Oct 26 dm  S.88 review of L2: kernel(K$AUTOLOGOUT, -2) returns the inactivity clock (keyin_idle_ms()) instead of the period, for the IDE's countdown.
 * 28 Oct 26 dm  S.88 phase 2: K_SHOW_SAFE (151), another session's text made safe to print by the kernel's one rule (show_ts_safe()), for PSTAT,
 *               PROFILER DISPLAY and HSM USER n, which print the $IPC records S<n>, F<n> and H<n> that any SD user can write.
 * 27 Oct 26 dm  S.87 batch 16: K_KEEP_SELECT (107) is gone with the KEEP.SELECT statement and OPTION CLEAR.SELECT; the number stays reserved.
 * 26 Oct 26 dm  W.11 F10: K_PHANTOM_NONCE (144), the secret a phantom() hands the new process in its environment (SD_PHANTOM_NONCE) so that the
 *               start-up records PHANTOM leaves in $ipc can be shown to come from the process that started it; phantom_nonce_import() takes
 *               it out of the environment as the phantom starts.
 * 24 Oct 26 dm  W.11 F9: the privilege keys (administrator, SH, OS.EXEC, SD.ACCOUNTS, the edit, NET and shared gates) set and answer process-private
 *               words (SET_MY_PRIV, MY_PRIV, SET_MY_GATE, MY_GATE: sysseg.h), not the user table entry; paths are under sd_sysdir().
 * 19 Oct 26 dm  S.67 stage 1: K_MASTERS (150), the master files: one request string in, one answer string out (masters.c masters_request).
 * 18 Oct 26 dm  S.66: K_SHARED_READ and K_SHARED_WRITE (the shared-account gates, set from $internal only), K_SHARED_REF (the acceptance test for an
 *               F-pointer into the shared account) and K_SHARED_ONCE (the audit line once per name); K_EDIT_KIND answers the REFUSING kind, 4 for
 *               shared.write (edit_refusal_for_name); K_EDIT_OK includes the shared.write rule.
 * 18 Oct 26 dm  Encryption layer 3: the K_NET set that ends an account scope (sign-on, API sign-on, LOGTO) also empties the key ring of the XE
 *               conversion (kr_wipe, sd_keyring.c).
 * 18 Oct 26 dm  S.65 slice 3e: K_EDIT_OK and K_EDIT_KIND accept the FILE VARIABLE of a file on another SD server (its edit kind was set at open from
 *               the remote file's name; any other file variable is refused, the administrator excepted); kernel(K_NET, -2) from a $internal program
 *               sends the queued closes of remote files (net_flush_closes).
 * 18 Oct 26 dm  S.65: setting K_NET from a $internal program (sign-on, the API server, LOGTO going in and coming back) calls net_close_all():
 *               the remote files and connections of the account scope that ended are dropped.
 * 17 Oct 26 dm  S.65 slice 1: K_NET (the per-account NET gate for SDNet remote files, set from $internal only; does nothing yet).
 * 17 Oct 26 dm  S.64 part 2: K_EDIT_OS_OK asks edit_os_path_refusal() with the target's own name counted when it is a directory or
 *               anything but a plain file (edit_leaf_counts: !OSCOPY / !IOSCOPY can copy INTO a program file or the private
 *               catalogue); K_EDIT_KIND and K_EDIT_OK answer EDIT_PROG for the private catalogue directory (edit_kind_of_path).
 * 17 Oct 26 dm  S.64: K_VOC_EDIT, K_BP_EDIT, K_DICT_EDIT (the edit gates, set from $internal only), K_EDIT_OK and K_EDIT_KIND (a $internal
 *               program asks whether the session may save a change to an open file) and K_EDIT_OS_OK (the same for an OS pathname).
 * 16 Oct 26 dm  K_PHANTOM_USER: PHANTOM USER n takes the user number n from those PHANTOMS keeps (QM4 gaps).
 * 31 Dec 23 SD launch - prior history suppressed
 * 28 Jul 24 mab remove op_cnctport() / CONNECT.PORT not supported
 * 11 Sep 26 dm  LOGOUT() reaps a slot whose process is gone and returns 2
 *               (the Windows port's PRE_RELEASE_FIXES 16).
 * 09 Sep 26 dm  K_ADMINISTRATOR: close the grant hole, matching the Windows
 *               port (PRE_RELEASE 19).  Only an $internal program may change
 *               USR_ADMIN now.
 * 14 Sep 26 dm  K_SET_USERNAME and K_ASSUME_USER (60, 61), the Windows port's
 *               keys for APISRVR's SCRAM login; on Linux assuming the user is
 *               initgroups/setgid/setuid (W.4 SCRAM phase 3).
 * 14 Sep 26 dm  op_login sizes the password from the string, not 32 bytes, so a
 *               longer password is not cut (S.14, conforming to the port).
 * 14 Sep 26 dm  S.18: op_login is a fail-closed stub, as the port's is -
 *               login_user() is removed and request 24 no longer calls login().
 * 11 Sep 26 dm  K_AUDIT (57, the Windows port's key) appends a record to the
 *               audit trail; the identity is stamped in k_error.c
 *               (PORT_ADOPTION 13).
 * 14 Sep 26 dm  K_INTERNAL: only an $internal program may change internal
 *               mode, in the shape of K_ADMINISTRATOR (PROJECT_STATUS S.8).
 * 29 Sep 26 dm  K_SET_LANGUAGE (38) removed: SD is English only.  Key 38 is
 *               retired, not reused; calling it is an illegal key.
 * END-HISTORY
 *
 * START-DESCRIPTION:
 *
 * END-DESCRIPTION
 *
 * START-CODE
 */

#include <time.h>
#include <unistd.h>
#include <ctype.h>
#include "sd.h"
#include "revstamp.h"
#include "header.h"
#include "tio.h"
#include "debug.h"
#include "keys.h"
#include "gpmmouse.h"
#include "syscom.h"
#include "config.h"
#include "options.h"
#include "dh_int.h"
#include "locks.h"
#include "sd_jobmark.h"
#include "sd_localsdsys.h"
#include "sd_ownaddr.h"
#include "sd_sftp.h"

extern int txn_nondurable; /* txn.c: the next COMMIT is non-durable (K_NON_DURABLE_TXN) */
void kr_wipe(void);        /* sd_keyring.c: empty the key ring of the XE conversion */

#include <sys/wait.h>
#include <pwd.h>
#include <grp.h>
#include <unistd.h>

Public bool case_sensitive;

/* 09 Sep 26 dm - the IsAdmin() declaration went with the function.  See
   linuxlb.c for why it is gone rather than merely unused.                    */
bool recover_users(void);
bool pid_is_alive(int pid);
void set_date(int32_t);

#define INPUT_FILL_MAX 3
Private char input_fill[INPUT_FILL_MAX + 1] = ""; /* K_INPUT_FILL_SET / _GET (sheet item 389) */
Private int16_t phantom_requested_user = 0;           /* PHANTOM USER n (16 Oct 26): the user number the next phantom() is to take, 0 for any */

/* 2 Dec 26 dm - S.319 (account-work-spec B1 and P1).  sdsys_entered: this process was admitted to SDSYS as the administrator - set the
   first time a $internal program turns K_ADMINISTRATOR on, and never cleared.  K_OS_SDSYS_USER answers it.  A phantom is a new process and
   starts without it.  is_sdsys_os_user(): the process runs as the sdsys OS user (real or effective uid), the identity that is in every
   account's group (S.103) and so must not carry an account's SH or OS.EXECUTE without the administrator flag (P1, below).           */
Private bool sdsys_entered = FALSE;

Private bool is_sdsys_os_user(void) {
  static int known = 0; /* 0 not looked up, 1 found, -1 no such user */
  static uid_t sdsys_uid;
  struct passwd *pw;

  if (known == 0) {
    pw = getpwnam("sdsys");
    if (pw != NULL) {
      sdsys_uid = pw->pw_uid;
      known = 1;
    } else
      known = -1;
  }
  return (known == 1) && ((getuid() == sdsys_uid) || (geteuid() == sdsys_uid));
}

/* 26 Oct 26 dm - W.11 F10.  The secret a phantom() gives the process it starts: 16 to 64 characters of the base64 alphabet, made by the PHANTOM
   verb (SDEXT SD_RANDBYTES) and staged with K_PHANTOM_NONCE 'S'.  It travels in the new process's ENVIRONMENT, which only that operating-system
   user (and root) can read; it is not stored in $ipc or in the shared segment.  phantom_nonce_next is the one for the next phantom() and is
   cleared by it; phantom_nonce_mine is the one THIS process was started with (a phantom only), answered by K_PHANTOM_NONCE 'G'.             */
#define PHANTOM_NONCE_MIN 16
#define PHANTOM_NONCE_MAX 64
#define PHANTOM_NONCE_ENV "SD_PHANTOM_NONCE"
Private char phantom_nonce_next[PHANTOM_NONCE_MAX + 1] = "";
Private char phantom_nonce_mine[PHANTOM_NONCE_MAX + 1] = "";

Private bool phantom_nonce_valid(const char *t) {
  size_t len = strlen(t);
  size_t k;
  char c;

  if ((len < PHANTOM_NONCE_MIN) || (len > PHANTOM_NONCE_MAX))
    return FALSE;
  for (k = 0; k < len; k++) {
    c = t[k];
    if (!(((c >= 'A') && (c <= 'Z')) || ((c >= 'a') && (c <= 'z')) || ((c >= '0') && (c <= '9')) || (c == '+') || (c == '/') || (c == '='))) {
      return FALSE;
    }
  }
  return TRUE;
}

/* phantom_nonce_import()  -  a phantom's first act (kernel.c): take the secret out of the environment, so that nothing it runs inherits it */

void phantom_nonce_import(void) {
  const char *p;

  phantom_nonce_mine[0] = '\0';
  if ((p = getenv(PHANTOM_NONCE_ENV)) != NULL) {
    if (phantom_nonce_valid(p))
      strcpy(phantom_nonce_mine, p);
    /* 26 Oct 26 (review of F10): unsetenv() drops only the pointer; the string itself stays in the stack area that /proc/<pid>/environ shows to the
       same user and to root for the life of the phantom, so it is wiped in place first */
    memset((char *)p, 0, strlen(p));
    unsetenv(PHANTOM_NONCE_ENV);
  }
}

/* phantom_child_environment()  -  op_phantom(): a copy of this process's environment for the new process to be started with.  Any
   SD_PHANTOM_NONCE already in it is left out; a non-empty nonce is added, as SD_PHANTOM_NONCE=<nonce> in BUF.  Answers a malloc'd array
   (its strings are this process's own and BUF), or NULL if it could not be made.                                                      */

extern char **environ;

Private char **phantom_child_environment(const char *nonce, char *buf, size_t bufsz) {
  size_t count = 0;
  size_t k;
  size_t m = 0;
  char **env;

  while ((environ != NULL) && (environ[count] != NULL))
    count++;
  if ((env = (char **)malloc((count + 2) * sizeof(char *))) == NULL)
    return NULL;
  for (k = 0; k < count; k++) {
    /* sizeof the name is its length and the NUL, which is the length of "NAME=" */
    if (strncmp(environ[k], PHANTOM_NONCE_ENV "=", sizeof(PHANTOM_NONCE_ENV)) != 0)
      env[m++] = environ[k];
  }
  if (nonce[0] != '\0') {
    snprintf(buf, bufsz, "%s=%s", PHANTOM_NONCE_ENV, nonce);
    env[m++] = buf;
  }
  env[m] = NULL;
  return env;
}
Private char input_null_char = '\0';               /* INPUTNULL (sheet item 408): '\0' for none */
Private char *reset_all_command = NULL;            /* LOGTO ... RESET ALL (item 30): the command the bottom command processor is to run */
Private bool run_exe(char *exe_name, char *cmd_line);

/* ======================================================================
   op_kernel()  -  KERNEL()  -  Miscellaneous kernel functions            */

void op_kernel() {
  /* Stack:

     |================================|=============================|
     |            BEFORE              |           AFTER             |
     |================================|=============================|
 top |  Qualifier                     |  Result                     |
     |--------------------------------|-----------------------------|
     |  Action key                    |                             |
     |================================|=============================|
     
   Keys:
     K$INTERNAL           Set or clear internal mode
     K$INTERNAL.QUERY     Query internal mode
     K$PAGINATE           Test or modify pagination flag
     K$FLAGS              Test/return program header flags
     K$DATE.FORMAT        European date format?
     K$CRTWIDE            Return display width
     K$CRTHIGH            Return display lines per page
     K$SET.DATE           Set current date
     K$IS.PHANTOM         Is this a phantom process
     K$TERM.TYPE          Terminal type name
     K$USERNAME           User name
     K$LOGIN.UID          Loginuid belongs to named user?
     K$WINSIZE            The terminal's size as the kernel last read it from the tty
     K$DATE.CONV          Set default date conversion
     K$PPID               Get parent process id
     K$USERS              Get user list
     K$INIPATH            Get ini file pathname
     K$FORCED.ACCOUNT     Force entry to named account unless set in $LOGINS
     K$SDNET              Get/set SDNet status flag
     K$CPROC.LEVEL        Get/set command processor level
     K$SUPPRESS.COMO      Supress/resume como file output
     K$ADMINISTRATOR      Get/set administrator rights
     K$SECURE             Secure system?
     K$GET.OPTIONS        Get options flags
     K$SET.OPTIONS        Set options flags
     K$PRIVATE.CATALOGUE  Set private catalogue pathname
     K$CLEANUP            Clean up defunct users
     K$COMMAND.OPTIONS    Get command line option flags
     K$CASE.SENSITIVE     REMOVE.TOKEN() cases sensitivity
     K$COLLATION          Set/clear sort collation data
     K$GET.SDNET.CONNECTIONS  Get details of open SDNet connections
     K$INVALIDATE.OBJECT  Invalidate object cache
     K$MESSAGE            Enable/disable message reception
     K$SET.EXIT.CAUSE     Set k_exit_cause
     K$COLLATION.NAME     Set primary collation map name
     K$AK.COLLATION       Select AK collation map
     K$EXIT.STATUS        Set exit status
     K$AUTOLOGOUT         Set/retrieve autologout period (-1 reads it; -2 reads the inactivity clock in ms)
     K$MAP.DIR.IDS        Enable/disable dir file id mapping
 */

  DESCRIPTOR *descr;
  int action;
  DESCRIPTOR result;
  int32_t n;
  char s[(MAX_PATHNAME_LEN * 2) + 1];
  int16_t i;
  int16_t j;
  char *p;
  int32_t *q;
  USER_ENTRY *uptr;
  STRING_CHUNK *str;

  InitDescr(&result, INTEGER);
  result.data.value = 0;

  descr = e_stack - 2;
  GetInt(descr);
  action = descr->data.value;

  descr = e_stack - 1;
  k_get_value(descr);

  switch (action) {
    case K_INTERNAL:
      /* 14 Sep 26 dm - S.8.  Setting was unguarded, as in the Windows port.
         KERNEL compiles only in internal mode, so this was reachable only
         from $internal code already; the guard makes that the rule rather
         than a consequence of BCOMP.  No shipped BASIC sets it (every caller
         passes -1); sd -internal sets it in C (sd.c).  A refused attempt is
         not an error and changes nothing, as for K_ADMINISTRATOR.            */
      GetInt(descr);
      if (descr->data.value < 0)
        result.data.value = internal_mode;
      else if (process.program.flags & HDR_INTERNAL)
        internal_mode = (descr->data.value != 0);

      break;

/* 20240219 mab always run in secure mode */
    case K_SECURE:
      GetInt(descr);
      if (descr->data.value < 0) {
//        if (is_nt)
          result.data.value = TRUE;
//        else
//          result.data.value = ((sysseg->flags & SSF_SECURE) != 0);
//      } else {
//        if (descr->data.value)
//          sysseg->flags |= SSF_SECURE;
//        else
//          sysseg->flags &= ~SSF_SECURE;
      }

      break;

    case K_LPTRHIGH: /* Same as SYSTEM(3) */
      if (process.program.flags & PF_PRINTER_ON)
        result.data.value = tio.lptr_0.lines_per_page;
      else
        result.data.value = tio.dsp.lines_per_page;

      break;

    case K_LPTRWIDE: /* Same as SYSTEM(2) */
      if (process.program.flags & PF_PRINTER_ON)
        result.data.value = tio.lptr_0.width;
      else
        result.data.value = tio.dsp.width;

      break;

    case K_PAGINATE:
      if ((n = descr->data.value) < 0) { /* Enquiry */
        result.data.value = (tio.dsp.flags & PU_PAGINATE) != 0;
      } else if (n == 2) { /* RUN NO.PAGE: headings never paginate */
        tio.dsp.flags |= PU_HF_NO_PAGE;
        tio.dsp.flags &= ~PU_PAGINATE;
      } else if (n == 3) { /* Lift the above */
        tio.dsp.flags &= ~PU_HF_NO_PAGE;
      } else { /* Set pagination state */
        if (n) {
          tio.dsp.flags |= PU_PAGINATE;
          tio.dsp.line = 0;
        } else {
          tio.dsp.flags &= ~PU_PAGINATE;
        }
      }
      break;

    case K_FLAGS:
      GetInt(descr);
      n = descr->data.value;
      if (n)
        result.data.value = ((process.program.flags & n) != 0);
      else
        result.data.value = process.program.flags;
      break;

    case K_DATE_FORMAT:
      GetInt(descr);
      n = descr->data.value;
      if (n >= 0)
        european_dates = (n != 0);
      result.data.value = european_dates;
      break;

    case K_CRTHIGH:
      tio_check_resize();
      result.data.value = tio.dsp.lines_per_page;
      break;

    case K_CRTWIDE:
      tio_check_resize();
      result.data.value = tio.dsp.width;
      break;

    /* 13 Oct 26 dm - the terminal's own size, as the kernel last read it from
       the tty: width, a field mark, height; null if it never could (no tty, or
       a terminal that says 0 by 0).  See linuxio.c and K_WINSIZE in keys.h.   */
    case K_WINSIZE: {
      int cols;
      int rows;

      if (console_window_size(&cols, &rows)) {
        sprintf(s, "%d%c%d", cols, FIELD_MARK, rows);
        k_put_c_string(s, &result);
      } else {
        k_put_c_string("", &result);
      }
    } break;

    case K_SET_DATE:
      GetInt(descr);
      set_date(descr->data.value);
      break;

    case K_IS_PHANTOM:
      result.data.value = is_phantom;
      break;

    case K_TERM_TYPE:
      k_get_string(descr);
      if (descr->data.str.saddr != NULL) {
        k_get_c_string(descr, s, 32);
        settermtype(s);
      }
      k_put_c_string(tio.term_type, &result);
      break;

    case K_USERNAME:
      k_put_c_string(process.username, &result);
      break;

    /* 09 Sep 26 dm - PRE_RELEASE 20.  WHO IS THE REAL PERSON?
       K_USERNAME above answers "who is this process running as", which after
       CPROC's drop is sdsys and before it is root.  Neither is a person, and
       the owner's definition of an administrator - a sudoers member who is
       ALSO a registered SD administrator - needs a person to look up.

       ON "sudo sd" THE PROCESS GENUINELY IS root.  getuid() is 0 and
       process.username comes from my_uptr->username (kernel.c:198), the OS
       identity.  That entry route is now closed at the front door (the
       teardown, S.26): a root session is refused outright, and the only
       administrator entry is a local session that already runs as the
       sdsys OS user, whose name the OS itself provides.  The K_REAL_USER
       accessor that answered "which person is behind the sudo" therefore
       has no caller and is gone.                                        */

    /* 14 Sep 26 dm - W.4 SCRAM phase 3.  THE WINDOWS PORT'S K_SET_USERNAME, AS
       WRITTEN: set the session user name.  process.username and
       my_uptr->username are what @LOGNAME, K_USERNAME and the audit trail read.
       $internal ONLY, and the name as it actually stands is returned, so a
       refused caller is told what it still is rather than getting an error -
       APISRVR compares the answer with the name it asked for.  An overlength
       name makes k_get_c_string answer -1 and nothing is set.               */
    case K_SET_USERNAME:
      {
        char uname[MAX_USERNAME_LEN + 1];

        if ((k_get_c_string(descr, uname, MAX_USERNAME_LEN) > 0) &&
            (process.program.flags & HDR_INTERNAL)) {
          strcpy(process.username, uname);
          strcpy((char *)(my_uptr->username), uname);
        }
      }
      k_put_c_string(process.username, &result);
      break;

    /* 14 Sep 26 dm - W.4 SCRAM phase 3.  BECOME THE AUTHENTICATED USER - the
       port's K_ASSUME_USER, whose Windows body is an S4U logon.  HERE THE API
       SERVER IS A ROOT PROCESS (sdclient@.service, sd -n -q) AND BECOMING THE
       USER IS WHAT login_user's PASSWORD PATH ALREADY DOES: initgroups, then
       setgid, then setuid, in that order, while still root (linuxio.c,
       S.15).  No password is involved - SCRAM never gives the server one.

       IT ANSWERS 1 OR 0 AND 0 MUST BE FATAL TO THE CALLER: a session that
       carries on believing it is the user while still root is worse than one
       that never started.  APISRVR refuses the login on 0.

       $internal ONLY, like K_SET_USERNAME, so an ordinary BASIC program cannot
       ask to become somebody else.  AND NEVER uid 0: no SCRAM login may end
       as root, whatever the register holds.  The drop is checked by reading
       the uids back, not assumed from the calls' return codes.  No way back
       to root is offered.                                                   */
    case K_ASSUME_USER:
      {
        char uname[MAX_USERNAME_LEN + 1];
        struct passwd *pwd;

        result.data.value = 0;
        if ((k_get_c_string(descr, uname, MAX_USERNAME_LEN) > 0) &&
            (process.program.flags & HDR_INTERNAL) &&
            (geteuid() == 0) &&
            ((pwd = getpwnam(uname)) != NULL) &&
            (pwd->pw_uid != 0) &&
            (initgroups(pwd->pw_name, pwd->pw_gid) == 0) &&
            (setgid(pwd->pw_gid) == 0) &&
            (setuid(pwd->pw_uid) == 0) &&
            (getuid() == pwd->pw_uid) && (geteuid() == pwd->pw_uid)) {
          result.data.value = 1;
        }
      }
      break;

    /* 18 Sep 26 dm - S.26, THE OWNER'S NIGHT RULING (evening): THE LOGIN
       ITSELF MUST BE SDSYS.  "sudo -u sdsys sd" and "su - sdsys" both arrive
       as the sdsys OS user on a local session, and the grant in CPROC could
       not tell them from the real thing.  The kernel's audit loginuid can:
       PAM sets it once at login (pam_loginuid.so is required in login,
       gdm-password and sshd on this box), every descendant process inherits
       it, and without root it cannot be written - sudo and su carry the
       elevating user's loginuid across, always.  This call answers 1 only
       when the loginuid is SET and belongs to the named user.  An unset
       loginuid (4294967295 - system services, containers) or an unreadable
       /proc answers 0, so those refuse rather than grant.  CPROC's
       administrator gate is the caller; nobody else asks this question.     */
    case K_LOGIN_UID:
      {
        char uname[MAX_USERNAME_LEN + 1];
        struct passwd *pwd;
        FILE *f;
        char buf[16];
        unsigned long int lu;

        result.data.value = 0;
        if ((k_get_c_string(descr, uname, MAX_USERNAME_LEN) > 0) &&
            ((pwd = getpwnam(uname)) != NULL) &&
            ((f = fopen("/proc/self/loginuid", "r")) != NULL)) {
          if (fgets(buf, sizeof(buf), f) != NULL) {
            lu = strtoul(buf, NULL, 10);
            if ((lu != 0) && (lu != 4294967295UL) &&
                (lu == (unsigned long int)(pwd->pw_uid))) {
              result.data.value = 1;
            }
          }
          fclose(f);
        }
      }
      break;

    /* S.102 stage 3 (2 Nov 26): kernel(K$JOB.MARK, 0) - the name of the scheduled administrator job this process is, or ''.  The command compared is
       the kernel's own single_command (the "sd '<command>'" text), never a value the caller passes.  A name, once answered, stays for the life of the
       process: every audit line it writes ends " job=<name>" (audit_message).  CPROC's local arm asks it before K$LOGIN.UID; sd-elevate asks the same
       of its own cgroup in shell.                                                                                                            */
    case K_JOB_MARK:
      {
        char jn[SD_JOB_NAME_MAX + 1];

        if ((sd_job_active[0] == '\0') && (sd_job_name(SD_JOB_CGROUP_FILE, SD_JOB_DIR, single_command, 0, jn, sizeof(jn)) == 0))
          strcpy(sd_job_active, jn);
        k_put_c_string(sd_job_active, &result);
      }
      break;

    /* 18 Nov 26 dm - S.267 (owner, 17-18 Nov 2026: SDSYS reached locally by the users the administrator lists, ssh and the API, both empty as
       delivered).  kernel(K$SDSYS.LOCAL, 0): the Linux user behind this session when it is a listed user's ssh login from this computer, or '';
       1: the reason word of the last '' (for the audit line); 'api' : @fm : user: 1 when that user is on the local API list, else 0.  Every fact is
       read from the fixed paths of sd_localsdsys.h with root (0) as the owner the files must have; nothing the caller passes but the word and, for
       'api', the user to look up.  CPROC asks 0 in the branch that would refuse an sdsys session with no sdsys login, and asks the SD password
       of sdsys before it grants; APISRVR asks 'api' for the socket peer's user while it is still root.  Answers only, never a grant.        */
    case K_SDSYS_LOCAL:
      {
        char arg[80];
        char nm[SD_LOCAL_NAME_MAX + 1];
        struct sd_local_facts lf;
        int alen = k_get_c_string(descr, arg, sizeof(arg) - 1);

        if ((alen == 1) && (arg[0] == '0')) {
          lf.list = SD_LOCAL_SSH_LIST;
          lf.loginuid = SD_LOCAL_LOGINUID;
          lf.sessionid = SD_LOCAL_SESSIONID;
          lf.cgroup = SD_LOCAL_CGROUP;
          lf.sessions = SD_LOCAL_SESSIONS;
          lf.group = SD_LOCAL_GROUP;
          lf.owner = 0;
          if (sd_local_ssh_user(&lf, nm, sizeof(nm), &sd_local_why) != 0)
            nm[0] = '\0';
          k_put_c_string(nm, &result);
        } else if ((alen == 1) && (arg[0] == '1')) {
          snprintf(arg, sizeof(arg), "%s", sd_local_why);   /* k_put_c_string takes a char *, the reason word is a const string */
          k_put_c_string(arg, &result);
        } else if ((alen > 4) && (strncmp(arg, "api", 3) == 0) && (arg[3] == FIELD_MARK)) {
          result.data.value = sd_local_listed(SD_LOCAL_API_LIST, arg + 4, SD_LOCAL_GROUP, 0, &sd_local_why);
        } else {
          sd_local_why = "bad-argument";
          k_put_c_string("", &result);
        }
      }
      break;

    case K_OWN_ADDR: /* 18 Nov 26, S.264: 1 the address is one of this machine's own, 0 not, -1 not an address / unreadable */
      {
        char own_arg[80];

        if (k_get_c_string(descr, own_arg, sizeof(own_arg) - 1) < 0)
          result.data.value = -1;
        else
          result.data.value = sd_own_address(own_arg);
      }
      break;

    case K_DATE_CONV:
      if ((result.data.value = (k_get_c_string(descr, s, 32))) > 0) {
        strcpy(default_date_conversion, s);
      }
      k_put_c_string(default_date_conversion, &result);
      break;

    case K_PPID:
      result.data.value = my_uptr->puid;
      break;

    case K_USERS:
      InitDescr(&result, STRING);
      result.data.str.saddr = NULL;
      ts_init(&(result.data.str.saddr), 128);
      GetInt(descr);
      n = descr->data.value; /* User number or zero for all */
      for (i = 1; i <= sysseg->max_users; i++) {
        uptr = UPtr(i);
        if (((n == 0) && (uptr->uid > 0)) || ((n != 0) && (uptr->uid == n))) {
          if (result.data.str.saddr != NULL)
            ts_copy_byte(FIELD_MARK);

          ts_printf("%d%c%d%c%s%c%d%c%d%c%s%c%s%c%d%c%s", (int)(uptr->uid), VALUE_MARK, (int)(uptr->pid), VALUE_MARK,
                    uptr->ip_addr, VALUE_MARK, (int)(uptr->flags | (uptr->grouped ? USR_GROUPED : 0)), VALUE_MARK, uptr->puid, VALUE_MARK,
                    uptr->username, VALUE_MARK, uptr->ttyname, VALUE_MARK, uptr->login_time, VALUE_MARK,
                    uptr->account);   /* 14 Oct 26: the ninth value (sheet 24, 29) */
          if (n)
            break;
        }
      }
      ts_terminate();
      break;

    case K_INIPATH:
      k_put_c_string(config_path, &result);
      break;

    case K_FORCED_ACCOUNT:
      k_put_c_string(forced_account, &result);
      break;

    case K_SDNET:
      if (descr->data.value < 0)
        result.data.value = ((my_uptr->flags & USR_SDNET) != 0);
      else if (descr->data.value)
        my_uptr->flags |= USR_SDNET;
      else
        my_uptr->flags &= ~USR_SDNET;
      break;

    case K_CPROC_LEVEL:
      if (descr->data.value > 0) {
        /* 12 Oct 26: a command level just entered starts without PTERM CTRL.FILTER */
        if (descr->data.value > cproc_level)
          ctrl_filter[(int16_t)(descr->data.value) & 63] = FALSE;
        cproc_level = (int16_t)(descr->data.value);
      }
      result.data.value = cproc_level;
      break;
      

    case K_SUPPRESS_COMO:
      if ((n = descr->data.value) < 0) { /* Enquiry */
        result.data.value = (tio.suppress_como);
      } else { /* Set suppression state */
        tio.suppress_como = (n != 0);
      }
      break;
/* 20240219 mab rebrand VBSRVR to APISRVR */
    case K_IS_SDAPISRVR:
      result.data.value = is_sdApiSrvr;
      break;

    case K_ADMINISTRATOR:
      GetInt(descr);
      n = descr->data.value;
      if (n >= 0) { /* Setting / clearing */
        /* 09 Sep 26 dm - PRE_RELEASE 19, matching the Windows port.  This had
           a hole at each end.  Any positive argument granted the flag, so a
           $internal program could make itself an administrator and every test
           of it was decorative; and the "|| IsAdmin()" meant an argument of
           zero re-granted rather than cleared whenever the caller ran as root,
           so an administrator could not be dropped - CPROC clears USR_ADMIN on
           a LOGTO and that clear did nothing for a root OS user.

           Only a program compiled $internal may change it now - which is LOGIN
           and CPROC, the two that own entry to an account.  Ordinary BASIC
           cannot reach KERNEL at all (BCOMP resolves it only in internal mode,
           BCOMP:3758), and measured 09 Sep 26 a non-internal program calling
           kernel(26,1) fails to compile with "Unrecognised statement".  A
           refused attempt is not an error: the result below reports the flag
           as it actually stands, so a caller that tried to grant itself rights
           is simply told it has none. */

        if (process.program.flags & HDR_INTERNAL) {
          SET_MY_PRIV(USR_ADMIN, n > 0);
          if (n > 0)
            sdsys_entered = TRUE; /* 2 Dec 26 S.319: the mark K_OS_SDSYS_USER answers; never cleared */
        }
      }
      result.data.value = MY_PRIV(USR_ADMIN);
      break;

    /* 2 Dec 26 dm - S.319: was this process admitted to SDSYS as the administrator?  Read-only; no argument is read (Windows' 174). */
    case K_OS_SDSYS_USER:
      result.data.value = sdsys_entered ? 1 : 0;
      break;

    /* 13 Oct 26 dm - S.63.  The per-account OS-access gates, back.  Set exactly like K_ADMINISTRATOR above:
       only a $internal program (LOGIN, CPROC - the two that own entry to an account) may change them, and
       they are loaded there from ACC$SH / ACC$OS.EXEC.  A non-internal caller cannot reach KERNEL at all
       (BCOMP), and an internal one that is not LOGIN or CPROC has no reason to call it with a positive
       argument.  USR_OS_EXEC is what op_sh.c reads; USR_SH is read by CPROC's SH gate through
       kernel(K$SH, -1).                                                                                 */

    /* 14 Oct 26 dm - sheet items 24, 29 and 38.  K_SET_ACCOUNT: the account the session is in, for the user table
       (LISTU, !LISTU).  Set only from a $internal program, like K_SET_USERNAME; the name as it stands is returned,
       so a refused caller is told what it still is.  An overlength name (k_get_c_string answers -1) sets nothing.
       K_USER_PEAK: the most user table cells in use at once since SD started.                                */
    case K_SET_ACCOUNT:
      {
        char aname[MAX_ACCOUNT_NAME_LEN + 1];

        if ((process.program.flags & HDR_INTERNAL) && (k_get_c_string(descr, aname, MAX_ACCOUNT_NAME_LEN) >= 0))
          strcpy((char *)(my_uptr->account), aname);
      }
      k_put_c_string((char *)(my_uptr->account), &result);
      break;

    case K_USER_PEAK:
      result.data.value = (int32_t)(sysseg->users_peak);
      break;

    /* 14 Oct 26 dm - sheet item 389: the fill string of INPUT var, length, fill (see keys.h). */
    case K_INPUT_FILL_SET:
      {
        char fillbuf[INPUT_FILL_MAX + 1];
        int fl = k_get_c_string(descr, fillbuf, INPUT_FILL_MAX);

        strcpy(input_fill, (fl >= 0) ? fillbuf : "");
      }
      k_put_c_string("", &result);
      break;

    case K_INPUT_FILL_GET:
      k_put_c_string(input_fill, &result);
      input_fill[0] = '\0';
      break;

    /* 14 Oct 26 dm - sheet item 408: INPUTNULL and INPUTTRAP (see keys.h) */
    case K_INPUT_NULL_SET:
      {
        char nullbuf[8];
        char old[2];

        old[0] = input_null_char;
        old[1] = '\0';
        if (k_get_c_string(descr, nullbuf, 7) >= 0)
          input_null_char = nullbuf[0]; /* the first character; a null string cancels */
        k_put_c_string(old, &result);
      }
      break;

    case K_INPUT_NULL_GET:
      {
        char cur[2];

        cur[0] = input_null_char;
        cur[1] = '\0';
        k_put_c_string(cur, &result);
      }
      break;

    case K_INPUT_TRAP_TEST:
      {
        char typed[8];
        struct PROGRAM *caller = process.program.prev; /* the program that executed the INPUT @ (we are in _INPUTAT) */
        char *p;

        result.data.value = 0;
        if ((caller != NULL) && (caller->itrap_chars[0] != '\0') && (k_get_c_string(descr, typed, 7) == 1) &&
            ((p = strchr(caller->itrap_chars, typed[0])) != NULL)) {
          int pos = (int)(p - caller->itrap_chars) + 1;

          caller->itrap_hit = (int16_t)((pos > caller->itrap_n) ? caller->itrap_n : pos);
          result.data.value = 1;
        }
      }
      break;

    case K_INPUT_TRAP_HIT:
      result.data.value = process.program.itrap_hit;
      process.program.itrap_hit = 0;
      break;

    case K_MAXMIN_POS_SET:
      if (k_get_c_string(descr, maxmin_pos, (int)sizeof(maxmin_pos) - 1) < 0)
        maxmin_pos[0] = '\0';
      break;

    /* 2 Dec 26 dm - S.319, account-work-spec P1.  A PROCESS RUNNING AS THE sdsys OS USER HOLDS SH AND OS.EXECUTE ONLY AS THE ADMINISTRATOR.
       Outside SDSYS (after a LOGTO, in a phantom started there, in a RUN.IN command) the session has no administrator flag but is still
       the OS user that can read and write every account, so an account's sh-on / os-on would run the account's code - code its own
       user could have planted for the administrator to test - with that power.  Refused here, for every caller: an attempt to set
       either on in such a process sets it off.  The administrator in SDSYS needs neither bit (USR_ADMIN passes both gates).  A program
       that needs a shell is tested with RUN.IN's run, which starts it as the account's own OS user (P2).                          */
    case K_SH:
      GetInt(descr);
      n = descr->data.value;
      if (n >= 0) {
        if (process.program.flags & HDR_INTERNAL)
          SET_MY_PRIV(USR_SH, (n > 0) && (MY_PRIV(USR_ADMIN) || !is_sdsys_os_user()));
      }
      result.data.value = MY_PRIV(USR_SH);
      break;

    case K_OS_EXEC:
      GetInt(descr);
      n = descr->data.value;
      if (n >= 0) {
        if (process.program.flags & HDR_INTERNAL)
          SET_MY_PRIV(USR_OS_EXEC, (n > 0) && (MY_PRIV(USR_ADMIN) || !is_sdsys_os_user()));
      }
      result.data.value = MY_PRIV(USR_OS_EXEC);
      break;

    case K_CLASS_MAIN: /* 16 Oct 26, QM4 Fixes item 484: see keys.h */
      GetInt(descr);
      class_main_ok = (descr->data.value != 0);
      break;

    case K_RESET_ALL: /* 16 Oct 26, QM4 Fixes item 30: see keys.h */
      s[0] = '\0';
      if (k_get_c_string(descr, s, sizeof(s) - 1) > 0) {
        if (is_sdApiSrvr) {
          result.data.value = 0; /* Refused: nothing to go back to */
        } else {
          if (reset_all_command != NULL)
            free(reset_all_command);
          reset_all_command = strdup(s);
          k_exit_cause = K_RESET_ALL_EXIT;
          result.data.value = 1;
        }
      } else { /* Take the kept command back */
        k_put_c_string((reset_all_command != NULL) ? reset_all_command : "", &result);
        if (reset_all_command != NULL) {
          free(reset_all_command);
          reset_all_command = NULL;
        }
      }
      break;

    case K_SD_ACCOUNTS: /* 16 Oct 26, QM4 gap 22: the SD.ACCOUNTS gate, set as K_OS_EXEC is */
      GetInt(descr);
      n = descr->data.value;
      if (n >= 0) {
        if (process.program.flags & HDR_INTERNAL)
          SET_MY_PRIV(USR_SD_ACCOUNTS, n > 0);
      }
      result.data.value = MY_PRIV(USR_SD_ACCOUNTS);
      break;

    /* 17 Oct 26 dm - S.64: the edit gates, set as K_SD_ACCOUNTS is (only from a $internal program; -1 asks).  Loaded at sign-on
       only; the administrator needs no grant (edit_permitted() passes it).                                                  */
    case K_VOC_EDIT:
    case K_BP_EDIT:
    case K_DICT_EDIT: {
      u_int16_t edit_bit = (action == K_VOC_EDIT) ? UG_VOC_EDIT : ((action == K_BP_EDIT) ? UG_BP_EDIT : UG_DICT_EDIT);

      GetInt(descr);
      n = descr->data.value;
      if (n >= 0) {
        if (process.program.flags & HDR_INTERNAL)
          SET_MY_GATE(edit_bit, n > 0);
      }
      result.data.value = MY_GATE(edit_bit);
    } break;

    /* 17 Oct 26 dm - S.65 slice 1: the NET gate, set as K_SD_ACCOUNTS is (only from a $internal program; -1 asks).  Account-scoped:
       loaded at sign-on, at LOGTO and by the API server.  It takes effect for the remote-file slices that follow and does nothing yet;
       the administrator will need no grant (as edit_permitted() passes it).                                                        */
    case K_NET:
      GetInt(descr);
      n = descr->data.value;

      /* 18 Oct 26 S.65 slice 3e: -2 from a $internal program sends the closes that were queued for file variables that went out of scope
         (CPROC does it at the prompt), so that a record lock taken through a remote file does not outlive its file variable.  The answer
         is the gate, as for -1; the caller's STATUS() is given back (the handler is BASIC and leaves its own).  From a program that is not
         $internal it is -1.                                                                                                         */
      if ((n == -2) && (process.program.flags & HDR_INTERNAL)) {
        n = process.status;
        net_flush_closes();
        process.status = n;
        result.data.value = MY_GATE(UG_NET);
        break;
      }
      if (n >= 0) {
        if (process.program.flags & HDR_INTERNAL) {
          SET_MY_GATE(UG_NET, n > 0);

          kr_wipe(); /* 18 Oct 26 dm - encryption layer 3: the keys of the XE conversion belong to the account scope that ended, too (sign-on, LOGTO either way) */

          /* 18 Oct 26 S.65: the gate is set when the account scope changes (sign-on, the API server's sign-on, LOGTO going in and
             coming back), and the remote files and connections belong to the account that opened them: drop them all.  Nothing
             happens unless this process ever opened one.  The handler is BASIC and moves the e-stack: nothing above is used after it. */
          result.data.value = MY_GATE(UG_NET);
          n = process.status; /* the handler is BASIC and leaves its own STATUS() behind; the caller's is given back */
          net_close_all();
          process.status = n;
          break;
        }
      }
      result.data.value = MY_GATE(UG_NET);
      break;

    /* K_EDIT_OK / K_EDIT_KIND: the argument is the pathname of an open file.  An $internal program is exempt from the test in
       op_dio3.c, so one that writes a file the USER named asks here first (see keys.h).                                      */
    case K_EDIT_OK:
    case K_EDIT_KIND: {
      char edit_name[MAX_PATHNAME_LEN + 1];

      /* No pathname is a refusal, not "nothing to guard": a gate that fails open on a path it cannot read is decoration (the
         administrator is the one session that is never refused).                                                          */
      edit_name[0] = '\0';
      result.data.value = 0;

      /* 18 Oct 26 S.65 slice 3e: the argument may be the FILE VARIABLE of a file on another SD server, which has no pathname here.  The
         kind is the one worked out from the remote file's name when it was opened.  Any other file variable has no pathname to ask
         about and is refused (fail closed; the administrator is never refused).  A string is handled as before. */
      if (descr->type == FILE_REF) {
        FILE_VAR *edit_fvar = descr->data.fvar;
        int edit_fkind = (edit_fvar->type == NET_FILE) ? (int)edit_fvar->access.net.edit_kind : EDIT_NONE;

        if (action == K_EDIT_OK) {
          if (MY_ADMIN())
            result.data.value = 1;
          else if (edit_fvar->type == NET_FILE)
            result.data.value = ((edit_fkind == EDIT_NONE) || edit_permitted(edit_fkind)) ? 1 : 0;
        } else
          result.data.value = edit_fkind;
        break;
      }

      if (action == K_EDIT_OK) {
        if (MY_ADMIN())
          result.data.value = 1;
        else if (k_get_c_string(descr, edit_name, MAX_PATHNAME_LEN) > 0)
          result.data.value = edit_ok_for_path(edit_name) ? 1 : 0;
      } else if (k_get_c_string(descr, edit_name, MAX_PATHNAME_LEN) > 0) {
        /* 18 Oct 26 S.66: after a refusal the answer is the REFUSING kind (4 for shared.write); a permitted file answers its raw kind */
        result.data.value = edit_refusal_for_name(edit_name);
        if (result.data.value == EDIT_NONE)
          result.data.value = edit_kind_of_path(edit_name);
      }
    } break;

    /* 17 Oct 26 dm - S.64: an OS pathname about to be written to (OSCOPY, a print file); see keys.h.  An empty or unreadable argument is
       a refusal for anybody who is not the administrator.                                                                       */
    case K_EDIT_OS_OK: {
      char edit_os_name[MAX_PATHNAME_LEN + 1];

      result.data.value = 0;
      if (MY_ADMIN())
        result.data.value = 1;
      else if (k_get_c_string(descr, edit_os_name, MAX_PATHNAME_LEN) > 0)
        /* The target may be a directory the file is copied INTO (a program file, the private catalogue): its own name counts then
           (edit_leaf_counts); a plain file or a name not made yet is a record, and only what is above it is asked. */
        result.data.value = (edit_os_path_refusal(edit_os_name, edit_leaf_counts(edit_os_name)) == EDIT_NONE) ? 1 : 0;
    } break;

    /* 18 Oct 26 dm - S.66: the shared-account gates, set as K_NET is (only from a $internal program; -1 asks), each its own bit and nothing
       else - no net_close_all().  Account-scoped: loaded at sign-on, at LOGTO and by the API server.  The kernel never reads the register;
       "blank means on" for shared.read is the loaders' rule.                                                                         */
    case K_SHARED_READ:
    case K_SHARED_WRITE: {
      u_int16_t shared_bit = (action == K_SHARED_READ) ? UG_SHARED_READ : UG_SHARED_WRITE;

      GetInt(descr);
      n = descr->data.value;
      if (n >= 0) {
        if (process.program.flags & HDR_INTERNAL)
          SET_MY_GATE(shared_bit, n > 0);
      }
      result.data.value = MY_GATE(shared_bit);
    } break;

    /* K_SHARED_REF: "<pathname><FM><fno><FM><catname>" - is that F-pointer target acceptable as a file of the shared account that other
       accounts may open by name?  Reads only.  An argument that does not split into three parts answers 0.  */
    case K_SHARED_REF: {
      char shared_buf[(3 * MAX_PATHNAME_LEN) + 4];
      char *shared_fno;
      char *shared_cat;

      result.data.value = 0;
      if (k_get_c_string(descr, shared_buf, (3 * MAX_PATHNAME_LEN) + 3) > 0) {
        shared_fno = strchr(shared_buf, FIELD_MARK);
        if (shared_fno != NULL) {
          *shared_fno++ = '\0';
          shared_cat = strchr(shared_fno, FIELD_MARK);
          if (shared_cat != NULL) {
            *shared_cat++ = '\0';
            result.data.value = shared_ref_ok(shared_buf, atoi(shared_fno), shared_cat) ? 1 : 0;
          }
        }
      }
    } break;

    /* K_SHARED_ONCE: 1 the first time this process is asked about a name, 0 afterwards (the audit line is written once per name) */
    case K_SHARED_ONCE: {
      char shared_name[MAX_PATHNAME_LEN + 1];

      shared_name[0] = '\0';
      (void)k_get_c_string(descr, shared_name, MAX_PATHNAME_LEN);
      result.data.value = shared_once(shared_name) ? 1 : 0;
    } break;

    /* 28 Oct 26 dm - S.88 phase 2: K_SHOW_SAFE, the text with every byte of the one rule as '?' (show_ts_safe(), op_lock.c), chunk by chunk,
       the same length.  No copy of the rule here: the BASIC readers of $IPC (PSTAT, PROFILER, HSM) ask this.                              */
    case K_SHOW_SAFE: {
      STRING_CHUNK* safe_chunk;

      k_get_string(descr);
      InitDescr(&result, STRING);
      result.data.str.saddr = NULL;
      ts_init(&(result.data.str.saddr), 128);
      for (safe_chunk = descr->data.str.saddr; safe_chunk != NULL; safe_chunk = safe_chunk->next)
        show_ts_safe(safe_chunk->data, (int)(safe_chunk->bytes));
      (void)ts_terminate();
    } break;

    /* May THIS ACCOUNT open this pathname?  An $internal program is exempt from the gate itself (it has to
       be, to do its work), so one that opens a file for the user - SED's PATH: - asks here first.        */
    case K_PATH_OK: {
      char path_ok_name[MAX_PATHNAME_LEN + 1];

      result.data.value = 0;
      if (k_get_c_string(descr, path_ok_name, MAX_PATHNAME_LEN) > 0)
        result.data.value = os_path_ok_for_account(path_ok_name) ? 1 : 0;
    } break;

    /* K_PATH_IN: "<directory><field mark><pathname>" - is the pathname inside the directory?  Geometry only (second
       sitting, 13 Oct): the caller has decided the directory is one the account may use.                     */
    case K_PATH_IN: {
      char path_in_buf[(2 * MAX_PATHNAME_LEN) + 2];
      char *path_in_sep;

      result.data.value = 0;
      if (k_get_c_string(descr, path_in_buf, (2 * MAX_PATHNAME_LEN) + 1) > 0) {
        path_in_sep = strchr(path_in_buf, FIELD_MARK);
        if (path_in_sep != NULL) {
          *path_in_sep = '\0';
          result.data.value = os_path_inside(path_in_buf, path_in_sep + 1) ? 1 : 0;
        }
      }
    } break;

    case K_FILESTATS:
      GetInt(descr);
      if (descr->data.value) { /* Reset counters */
        memset((char *)&(sysseg->global_stats), 0, sizeof(struct FILESTATS));
        sysseg->global_stats.reset = sdtime();
      } else {
        InitDescr(&result, STRING);
        result.data.str.saddr = NULL;
        ts_init(&(result.data.str.saddr), 5 * FILESTATS_COUNTERS);
        for (i = 0, q = (int32_t *)&(sysseg->global_stats.reset); i < FILESTATS_COUNTERS; i++, q++) {
          ts_printf("%d\xfe", *q);
        }
        (void)ts_terminate();
      }
      break;

    case K_TTY:
      k_put_c_string((char *)(my_uptr->ttyname), &result);
      break;

    case K_GET_OPTIONS:
      for (i = 0; i < NumOptions; i++)
        s[i] = option_flags[i] + '0';

      s[NumOptions] = '\0';
      k_put_c_string(s, &result);
      break;

    case K_SET_OPTIONS:
      j = k_get_c_string(descr, s, 200);
      for (i = 0; (i < j) && (i < NumOptions); i++)
        SetOption(i, s[i] == '1');

      break;

    case K_PRIVATE_CATALOGUE:
      j = k_get_c_string(descr, private_catalogue, MAX_PATHNAME_LEN);
      break;

    case K_CLEANUP:
      result.data.value = recover_users();
      break;

    /* 15 Oct 26 dm - QM4 gaps Q-8.  Is the process with this id still there?  (The user table keeps a killed session's
       slot until "sd -cleanup", so INHIBIT.LOGIN's setter is judged by the process, not by the table.)  1 or 0.        */
    case K_PID_ALIVE:
      GetInt(descr);
      result.data.value = pid_is_alive((int)(descr->data.value));
      break;

    /* 15 Oct 26 dm - QM4 gaps Q-8, COMMAND.LOGGING.  See keys.h.  The file is the user's own (mode 0600), and is opened
       with O_NOFOLLOW so that a link left in its place is not written through. */
    case K_NON_DURABLE_TXN:
      GetInt(descr);
      txn_nondurable = (descr->data.value != 0);
      result.data.value = txn_nondurable;
      break;

    case K_PHANTOM_USER:
      /* PHANTOM USER n: see keys.h.  op_phantom() takes the number and checks it against PHANTOMS and the user map. */
      GetInt(descr);
      phantom_requested_user = (int16_t)descr->data.value;
      result.data.value = 1;
      break;

    /* 26 Oct 26 dm - W.11 F10: see keys.h.  'S' + text stages the secret for the next phantom() (nothing is staged unless the text is of the
       right shape); 'G' answers the secret this process was started with.  Any other argument answers 0 and changes nothing.            */
    case K_PHANTOM_NONCE:
      (void)k_get_c_string(descr, s, sizeof(s) - 1);
      if (s[0] == 'S') {
        phantom_nonce_next[0] = '\0';
        if (phantom_nonce_valid(s + 1)) {
          strcpy(phantom_nonce_next, s + 1);
          result.data.value = 1;
        }
      } else if ((s[0] == 'G') && (s[1] == '\0')) {
        k_put_c_string(phantom_nonce_mine, &result);
      }
      break;

    case K_LOCK_TRACE: {
      /* LOCK.TRACER (see keys.h).  Only an administrator changes it.  Starting makes an EMPTY locktrace file in the system
         directory - owner the caller, group the system directory's, mode 0620, so that the administrator reads it and the
         users of SD append to it - and refuses a link or a file that is not a plain one in its place.                  */
      int lt_arg;
      struct stat lt_dir;
      char lt_path[MAX_PATHNAME_LEN + 1];
      char lt_dirpath[MAX_PATHNAME_LEN + 1];
      int lt_fd;

      GetInt(descr);
      lt_arg = (int)descr->data.value;
      if (lt_arg == -1) {
        result.data.value = sysseg->lock_trace;
      } else if (!MY_ADMIN()) {
        result.data.value = -1;
      } else if (lt_arg == 0) {
        sysseg->lock_trace = 0;
        result.data.value = 0;
      } else {
        result.data.value = -1;
        if (snprintf(lt_path, sizeof(lt_path), "%s%clocktrace", sd_sysdir(), DS) < (int)sizeof(lt_path)) {
          lt_fd = open(lt_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0620);
          if (lt_fd >= 0) {
            (void)fchmod(lt_fd, 0620);
            snprintf(lt_dirpath, sizeof(lt_dirpath), "%s", sd_sysdir());
            /* 14 Nov 26 dm - the group change is reported: without it the trace keeps this session's group and the
               administrator's group may not read it.  The trace still runs.  */
            if (stat(lt_dirpath, &lt_dir) == 0 && fchown(lt_fd, (uid_t)-1, lt_dir.st_gid) != 0)
              log_message("lock.tracer: could not give locktrace the group of the system directory");
            close(lt_fd);
            sysseg->lock_trace = 1;
            result.data.value = 1;
          }
        }
      }
    } break;

    case K_PROFILER:
      /* The application event profiler of this process (see keys.h and profiler.c).  Anyone may profile their own process. */
      GetInt(descr);
      if (descr->data.value == -2) {
        prof_dump(&result);
      } else {
        if (descr->data.value >= 0)
          prof_set((int16_t)(descr->data.value & PROF_ALL));
        result.data.value = prof_mask;
      }
      break;

    case K_PROFILER_USER: {
      /* Start or stop the profiler in another process.  The administrator only: what a profile holds is the files another
         user's programs open and the commands they execute. */
      int32_t pu_arg;
      int16_t pu_user;
      int16_t pu_i;
      USER_ENTRY* pu_ptr;

      GetInt(descr);
      pu_arg = descr->data.value;
      pu_user = (int16_t)(pu_arg / 4096);
      result.data.value = -1;
      if (MY_ADMIN() && (pu_arg > 0)) {
        result.data.value = 0;
        StartExclusive(SHORT_CODE, 66);
        for (pu_i = 1; pu_i <= sysseg->max_users; pu_i++) {
          pu_ptr = UPtr(pu_i);
          if ((pu_ptr->uid == pu_user) && (pu_user > 0)) {
            pu_ptr->prof_request = (int16_t)((pu_arg & 2048) ? (0x4000 | (pu_arg & PROF_ALL)) : 0);
            pu_ptr->events |= EVT_PROFILER;
            result.data.value = 1;
            break;
          }
        }
        EndExclusive(SHORT_CODE);
      }
    } break;

    case K_USER_STATS: {
      int16_t us_i;
      USER_ENTRY* us_ptr;
      int32_t us_n;

      InitDescr(&result, STRING);
      result.data.str.saddr = NULL;
      ts_init(&(result.data.str.saddr), 128);
      GetInt(descr);
      us_n = descr->data.value; /* A user number, or zero for all */
      for (us_i = 1; us_i <= sysseg->max_users; us_i++) {
        us_ptr = UPtr(us_i);
        if (((us_n == 0) && (us_ptr->uid > 0)) || ((us_n != 0) && (us_ptr->uid == us_n))) {
          if (result.data.str.saddr != NULL)
            ts_copy_byte(FIELD_MARK);
          ts_printf("%d%c%d%c%d%c%d%c%d%c%d%c%d%c%d%c%d%c%d%c%d%c%d%c%d%c%s", (int)(us_ptr->uid), VALUE_MARK,
                    (int)(us_ptr->ustats.opens), VALUE_MARK, (int)(us_ptr->ustats.reads), VALUE_MARK,
                    (int)(us_ptr->ustats.writes), VALUE_MARK, (int)(us_ptr->ustats.deletes), VALUE_MARK,
                    (int)(us_ptr->ustats.clears), VALUE_MARK, (int)(us_ptr->ustats.selects), VALUE_MARK,
                    (int)(us_ptr->ustats.ak_reads), VALUE_MARK, (int)(us_ptr->ustats.ak_writes), VALUE_MARK,
                    (int)(us_ptr->ustats.ak_deletes), VALUE_MARK, (int)(us_ptr->ustats.splits), VALUE_MARK,
                    (int)(us_ptr->ustats.merges), VALUE_MARK, (int)(us_ptr->ustats.reset), VALUE_MARK,
                    us_ptr->username);
          if (us_n)
            break;
        }
      }
      ts_terminate();
    } break;

    case K_GROUP_PHANTOM: {
      /* PHANTOM GROUP: the phantom with this user number, if it is one this process started, is to be logged out when this
         process ends (ReleaseLicence).  Returns 1 if it was marked, 0 if not. */
      int16_t gu;
      USER_ENTRY* gptr;

      GetInt(descr);
      gu = (int16_t)descr->data.value;
      result.data.value = 0;
      StartExclusive(SHORT_CODE, 69);
      gptr = UserPtr(gu);
      if ((gptr != NULL) && (gptr->puid == process.user_no) && (gptr->uid == gu)) {
        gptr->grouped = 1;
        result.data.value = 1;
      }
      EndExclusive(SHORT_CODE);
    } break;

    case K_CMDLOG: {
      char* cl_dir;
      char cl_name[MAX_PATHNAME_LEN + 1];
      char cl_cwd[MAX_PATHNAME_LEN + 1];
      int cl_fd;

      GetInt(descr);
      n = descr->data.value;
      if (n == 0) {
        cmdlog_path[0] = '\0';
      } else if ((n > 0) && (cmdlog_path[0] == '\0')) {
        /* The account directory, never TEMPDIR: that is /tmp unless sd.conf says otherwise (config.c fills it in), a
           directory every user can write to, where another user could make the file first and be handed the log. */
        if (getcwd(cl_cwd, sizeof(cl_cwd)) == NULL)
          cl_cwd[0] = '\0';
        cl_dir = cl_cwd;
        if ((cl_dir[0] != '\0') &&
            (snprintf(cl_name, sizeof(cl_name), "%s%cclog.%d.log", cl_dir, DS, (int)process.user_no) < (int)sizeof(cl_name))) {
          cl_fd = open(cl_name, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600);
          if (cl_fd >= 0) {
            close(cl_fd);
            strcpy(cmdlog_path, cl_name);
          }
        }
      }
      k_put_c_string(cmdlog_path, &result);
    } break;

    case K_CMDLOG_WRITE: {
      char cw_line[4200];
      char cw_cmd[4096 + 1];
      int cw_n;
      int cw_fd;
      char* cw_p;
      char* cw_origin;
      char* cw_command;

      result.data.value = 0;
      if (cmdlog_path[0] != '\0') {
        if (k_get_c_string(descr, cw_cmd, (int)sizeof(cw_cmd) - 1) < 0)
          cw_cmd[0] = '\0';
        cw_p = strchr(cw_cmd, FIELD_MARK); /* origin, then the command */
        if (cw_p != NULL) {
          *cw_p++ = '\0';
          cw_origin = cw_cmd;
          cw_command = cw_p;
        } else {
          cw_origin = "";
          cw_command = cw_cmd;
        }
        {
          char* q;

          for (q = cw_command; *q != '\0'; q++) { /* one line per command: control characters become spaces */
            if (((u_char)*q < 32) || ((u_char)*q == 127))
              *q = ' ';
          }
          for (q = cw_origin; *q != '\0'; q++) {
            if (((u_char)*q < 32) || ((u_char)*q == 127))
              *q = ' ';
          }
        }
        cw_n = snprintf(cw_line, sizeof(cw_line), "%ld\t%d\t%s\t%s\t%s\n", (long)time(NULL), (int)process.user_no,
                        (char*)(my_uptr->username), cw_origin, cw_command);
        if (cw_n > 0) {
          if (cw_n > (int)sizeof(cw_line) - 1) {
            cw_n = (int)sizeof(cw_line) - 1;
            cw_line[cw_n - 1] = '\n';
          }
          cw_fd = open(cmdlog_path, O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC);
          if (cw_fd >= 0) {
            if (write(cw_fd, cw_line, (size_t)cw_n) == (ssize_t)cw_n)
              result.data.value = 1;
            close(cw_fd);
          }
        }
      }
    } break;

    case K_OBJKEY:
      result.data.value = object_key;
      break;

    case K_COMMAND_OPTIONS:
      result.data.value = command_options;
      break;

    case K_CASE_SENSITIVE:
      GetInt(descr);
      if (descr->data.value < 0)
        result.data.value = case_sensitive;
      else
        case_sensitive = (descr->data.value != 0);
      break;

    case K_HSM:
      GetInt(descr);
      switch (descr->data.value) {
        case 0: /* Disable */
          hsm = FALSE;
          break;
        case 1: /* Enable */
          hsm_on();
          break;
        case 2: /* Return data */
          InitDescr(&result, STRING);
          result.data.str.saddr = hsm_dump();
          break;
      }
      break;

    case K_COLLATION:
      k_get_string(descr);
      if (descr->data.str.saddr == NULL) {
        primary_collation = NULL;
        collation = NULL;
      } else {
        str = s_make_contiguous(descr->data.str.saddr, NULL);
        descr->data.str.saddr = str;
        memcpy(primary_collation_map, str->data, 256);
        primary_collation = primary_collation_map;
        collation = primary_collation_map;
      }
      break;

    case K_GET_SDNET_CONNECTIONS:
      /* SDNet removed (plan G4). The key is kept accepted so a program asking
         does not fail, but there are never any connections now. */
      InitDescr(&result, STRING);
      result.data.str.saddr = NULL;
      break;

    case K_INVALIDATE_OBJECT:
      invalidate_object();
      break;

    case K_MESSAGE:
      GetInt(descr);
      n = descr->data.value;
      if (n == 0)
        my_uptr->flags |= USR_MSG_OFF;
      else if (n > 0)
        my_uptr->flags &= ~USR_MSG_OFF;
      result.data.value = (my_uptr->flags & USR_MSG_OFF) == 0;
      break;

    case K_SET_EXIT_CAUSE:
      GetInt(descr);
      k_exit_cause = descr->data.value;
      break;

    case K_COLLATION_NAME:
      setsdstring(&collation_map_name, descr);
      break;

    case K_AK_COLLATION:
      if (descr->type == STRING) {
        str = descr->data.str.saddr;
        collation = (str == NULL) ? NULL : str->data;
      } else
        collation = primary_collation;
      break;

    case K_EXIT_STATUS:
      GetInt(descr);
      exit_status = descr->data.value;
      break;

    case K_CASE_MAP:
      GetString(descr);
      if ((str = descr->data.str.saddr) == NULL)
        set_default_character_maps();
      else {
        uc_chars[(u_char)(str->data[1])] = str->data[0];
        lc_chars[(u_char)(str->data[0])] = str->data[1];
        char_types[(u_char)(str->data[0])] |= CT_ALPHA | CT_GRAPH;
        char_types[(u_char)(str->data[1])] |= CT_ALPHA | CT_GRAPH;
      }
      break;

    case K_AUTOLOGOUT:
      GetInt(descr);
      if (descr->data.value >= 0)
        autologout = descr->data.value;
      /* 28 Oct 26 dm - S.88 review of L2: an argument of -2 gives the inactivity clock instead of the period (read only; keyin_idle_ms(), linuxio.c) */
      result.data.value = (descr->data.value == -2) ? keyin_idle_ms() : autologout;
      break;

    case K_MAP_DIR_IDS:
      GetInt(descr);
      if (descr->data.value >= 0)
        map_dir_ids = (descr->data.value != 0);
      result.data.value = map_dir_ids;
      break;

    case K_IN_GROUP:
      k_get_c_string(descr, s, 64);
      result.data.value = in_group(s);
      break;

    case K_BREAK_HANDLER:
      k_get_c_string(descr, s, 64);
      setstring(&process.program.break_handler, s);
      break;

    case K_RUNEXE:
      k_get_c_string(descr, s, sizeof(s) - 1);
      p = strchr(s, ' ');
      if (p != NULL) {
        *(p++) = '\0';
      }
      result.data.value = run_exe(s, p);
      break;

    /* 11 Sep 26 dm - PORT_ADOPTION 13, the Windows port's K_AUDIT.  The caller
       passes what happened and NOT who did it: audit_message() stamps the
       identity itself, from my_uptr and (under sudo) SUDO_USER, which no BASIC
       program can supply.  Returns 0 always - there is no failure a caller
       could act on, and the login path must not be stopped by an unwritable
       audit file.                                                          */
    case K_AUDIT:
      k_get_c_string(descr, s, sizeof(s) - 1);
      audit_message(s);
      break;

    /* 31 Oct 26 dm - S.94: the Linux console's mouse through gpm (gpmmouse.c).  1 connects (answer 1 if it did), 0 disconnects, 2 asks.  Any program: it connects nothing for a
       session that is not on a text console, and it only changes where mouse input comes from. */
    case K_GPM:
      GetInt(descr);
      result.data.value = 0;
      switch (descr->data.value) {
        case 0:
          gpm_disable();
          break;
        case 1:
          result.data.value = gpm_enable();
          break;
        case 2:
          result.data.value = (gpm_fd() >= 0) ? 1 : 0;
          break;
      }
      break;

    /* 23 Oct 26 dm - S.69 step 2: the in-SD AI helper (op_ai.c), a transport that only a $internal program may use. */
    case K_AI_START:
    case K_AI_POLL:
    case K_AI_CANCEL:
    case K_AI_STATUS:
      k_ai(action, descr, &result);
      break;

    /* 15 Nov 26 dm - S.242 stage 3: the file transfer slot (RECEIVE / SEND) and the transfer server's side of it; $internal only (sd_sftp.c) */
    case K_XFER:
      k_xfer(descr, &result);
      break;

    default:
      k_error("Illegal KERNEL() action key (%d)", action);
  }

  k_dismiss();
  *(e_stack - 1) = result;
}

/* ======================================================================
   op_lgnport()  -  Login a serial port process                           */

void op_lgnport() {
  /* Stack:

     |================================|=============================|
     |            BEFORE              |           AFTER             |
     |================================|=============================|
 top | Account name                   |  Successful? (true/false)   |
     |--------------------------------|-----------------------------|
     | Port name{:params}             |                             |
     |================================|=============================|
 */

  bool status = FALSE;

  process.status = ER_UNSUPPORTED;

  k_dismiss();
  k_dismiss();

  InitDescr(e_stack, INTEGER);
  (e_stack++)->data.value = status;
}

/* ======================================================================
   op_option()  -  OPTION() function                                      */

void op_option() {
  /* Stack:

     |================================|=============================|
     |            BEFORE              |           AFTER             |
     |================================|=============================|
 top |  Option number                 |  Option state               |
     |================================|=============================|
 */

  DESCRIPTOR *descr;
  int opt;

  descr = e_stack - 1;
  GetInt(descr);
  opt = descr->data.value;
  if ((opt >= 0) && (opt < NumOptions))
    descr->data.value = Option(opt);
  else
    descr->data.value = 0;
}

/* ======================================================================
   op_phantom()  -  PHANTOM  -  Start new process                         */

void op_phantom() {
  /* Stack:

     |================================|=============================|
     |            BEFORE              |           AFTER             |
     |================================|=============================|
 top |                                |  SD user id, zero if fails  |
     |================================|=============================|
 */

  int16_t i;
  USER_ENTRY *uptr;
  int16_t phantom_user_index;
  int16_t phantom_uid = 0;
  int16_t requested_user;
  char path[MAX_PATHNAME_LEN + 1];
  char option[15 + 1];
  int cpid;
  char nonce_var[sizeof(PHANTOM_NONCE_ENV) + PHANTOM_NONCE_MAX + 1];
  char **child_env;

  /* Reserve a user table entry for the phantom process */

  requested_user = phantom_requested_user; /* PHANTOM USER n: asked for once, for this phantom only */
  phantom_requested_user = 0;

  /* 26 Oct 26 dm - W.11 F10.  The environment the new process starts with is made HERE, before the fork, from this process's own: with the
     staged secret in it (and any SD_PHANTOM_NONCE of this process's own taken out, so that a phantom started without one has none), asked for
     once, for this phantom only.  Nothing is changed in this process's environment, and the child allocates nothing.                       */

  child_env = phantom_child_environment(phantom_nonce_next, nonce_var, sizeof(nonce_var));
  phantom_nonce_next[0] = '\0';
  if (child_env == NULL)
    goto exit_op_phantom;

  StartExclusive(SHORT_CODE, 38);
  phantom_user_index = 0;
  for (i = 1; i <= sysseg->max_users; i++) {
    uptr = UPtr(i);
    if (uptr->uid == 0) /* Spare cell */
    {
      if (requested_user != 0) {
        /* 16 Oct 26 dm - PHANTOM USER n.  The number has to be one PHANTOMS keeps, and nobody may hold it; if either fails no
           cell is taken and phantom() answers 0.                                                                       */
        if ((sysseg->phantoms_range == 0) || (requested_user < sysseg->phantoms_base) ||
            (requested_user >= sysseg->phantoms_base + sysseg->phantoms_range) || *(UMap(requested_user)))
          break;
        *(UMap(requested_user)) = i;
        phantom_uid = requested_user;
      } else
        phantom_uid = assign_user_no(i, FALSE);
      uptr->uid = phantom_uid;
      uptr->puid = process.user_no;
      uptr->grouped = 0;
      strcpy((char *)(uptr->username), (char *)(my_uptr->username));
      strcpy((char *)(uptr->account), (char *)(my_uptr->account));   /* 14 Oct 26: starts in its parent's account */
      phantom_user_index = i;
      break;
    }
  }
  EndExclusive(SHORT_CODE);

  if (phantom_user_index == 0)
    goto exit_op_phantom;

  /* Construct command for CreateProcess */

  cpid = fork();
  if (cpid == 0) { /* Child process */
    //0387   close(0);
    //0387   close(1);
    //0387   close(2);
    for (i = 3; i < 1024; i++)
      close(i); /* 0401 */

    /* 14 Nov 26 dm - a failed daemon() (its own fork) leaves the phantom running, attached to this process group; it is
       now said in the error log rather than ignored.  */
    if (daemon(1, 1) != 0)
      log_message("phantom: daemon() failed; the phantom runs without detaching");
    release_pipe_fds(); /* 14 Nov 26 S.241: a session run through a pipe must not hand that pipe to its phantom */
    /* converted to snprintf() -gwb 22Feb20 */
    if (snprintf(path, MAX_PATHNAME_LEN + 1, "%s/bin/sd", sd_sysdir()) >= (MAX_PATHNAME_LEN + 1)) {
      /* 16 Oct 26 (openQM 280): this is the CHILD.  It used to report the error and go on through the rest of the function as
         a second copy of the program that called PHANTOM, with the user cell reserved for a phantom that never started. */
      /* 17 Nov 26 dm - S.62 P-4608: said in the error log (the child has no terminal of its own), not silently. */
      log_message("phantom: cannot start a phantom - the path of bin/sd is too long");
      _exit(1);
    }
    sprintf(option, "-p%d", phantom_user_index);
    execle(path, path, option, (char *)NULL, child_env); /* 26 Oct 26 F10: with the environment made above */
    /* execle() only returns when it failed.  17 Nov 26 dm - S.62 P-4608: the failure goes to the error log, as the Windows
       port reports it, rather than the phantom vanishing without a word. */
    {
      char phantom_msg[MAX_PATHNAME_LEN + 128];
      snprintf(phantom_msg, sizeof(phantom_msg), "phantom: cannot start a phantom from %s - %s", path, strerror(errno));
      log_message(phantom_msg);
    }
    _exit(1);
  } else if (cpid == -1) { /* Error */
    *(UMap(uptr->uid)) = 0;
    uptr->uid = 0; /* Release reserved user cell */
    uptr->puid = 0;
    phantom_uid = 0;
  } else { /* Parent process */
    waitpid(cpid, NULL, WNOHANG);
  }

exit_op_phantom:
  free(child_env); /* the child never gets here: it is the new program or it has gone; the secret is only in the environment it was given */
  memset(nonce_var, 0, sizeof(nonce_var));
  InitDescr(e_stack, INTEGER);
  (e_stack++)->data.value = phantom_uid;
}

/* ======================================================================
   op_chgphant()  -  Make process a "chargeable" phantom                  */

void op_chgphant() {
  /* Stack:

     |================================|=============================|
     |            BEFORE              |           AFTER             |
     |================================|=============================|
 top |                                |  1 = ok, 0 = error          |
     |================================|=============================|
 */

  bool status = TRUE;

  InitDescr(e_stack, INTEGER);
  (e_stack++)->data.value = status;
}


/* ======================================================================
   op_login()  -  LOGIN()  -  Perform login for socket based process      */

void op_login() {
  /* Stack:

     |================================|=============================|
     |            BEFORE              |           AFTER             |
     |================================|=============================|
 top |  Password                      |  1 = ok, 0 = error          |
     |--------------------------------|-----------------------------|
     |  User name                     |                             |
     |================================|=============================|
 */

/* 14 Sep 26 dm - S.18.  FAILS CLOSED, as the Windows port's has since 17 Aug
   26.  The opcode is kept only because opcodes.h is positional, and BCOMP's
   int.intrinsics and bbcmp.py's intrinsic table are matched to it - removing
   the intrinsic is a multi-sided edit for no gain.

   login_user() is gone (linuxio.c says why), and APISRVR's request 24, its
   one caller, answers 5275 without calling login().  Anything still calling
   login() is using a route that no longer exists, so FALSE is the honest
   answer.  The arguments are discarded unread: the password is never copied
   into a buffer, so there is nothing to wipe.                              */

  k_dismiss();   /* Password */
  k_dismiss();   /* User name */

  InitDescr(e_stack, INTEGER);
  (e_stack++)->data.value = FALSE;
}

/* ======================================================================
   op_logout()  -  LOGOUT()  -  Logout phantom process                    */

void op_logout() {
  /* Stack:

     |================================|=============================|
     |            BEFORE              |           AFTER             |
     |================================|=============================|
 top |  Immediate flag                |  1 = ok, 2 = reaped,        |
     |                                |  0 = error                  |
     |--------------------------------|-----------------------------|
     |  User number                   |                             |
     |================================|=============================|

 11 Sep 26 Windows port - PRE_RELEASE_FIXES 16.  2 IS A DIFFERENT OUTCOME, NOT
 A WARMER 1.  Raising EVT_TERMINATE at a process that no longer exists sets
 USR_LOGOUT and nothing ever clears it, so LISTU reads "(logout pending)" for
 ever and the file the dead session held stays locked.  When the process is
 gone the slot is REAPED instead, and the caller must be able to tell the two
 apart: "asked it to go" against "it was already gone and has been cleared".
 2 IS TRUTHY, WHICH IS WHY IT IS SAFE: every existing caller writes
 "if not(logout(...))" or takes the value as a flag.
 */

  DESCRIPTOR *descr;
  int user;
  int status = 0;
  bool immediate;

  /* Get immediate flag */

  descr = e_stack - 1;
  GetBool(descr);
  immediate = (descr->data.value != 0);
  k_pop(1);

  /* Get user number */

  descr = e_stack - 1;
  GetInt(descr);
  user = descr->data.value;

  if (user == 0) {
    k_exit_cause = (immediate) ? K_LOGOUT : K_TERMINATE;
    status = 1;
  } else if (reap_lost_user((int16_t)user)) {
    /* THE PROCESS WAS ALREADY GONE.  Its slot, and every file, record, group
       and task lock it still held, have been released.  Tried BEFORE
       raise_event() deliberately: raising an event at a process that cannot
       receive it is what sets USR_LOGOUT, so asking in the other order would
       still leave "(logout pending)" behind on the way past. */
    status = 2;
  } else {
    log_printf(sysmsg(1027), user); /* Force logout initiated for user %d */
    status = raise_event((immediate) ? EVT_LOGOUT : EVT_TERMINATE, user);
  }

  descr->data.value = status;
  return;
}

/* ======================================================================
   op_events()  -  EVENTS()                                               */

void op_events() {
  /* Stack:

     |================================|=============================|
     |            BEFORE              |           AFTER             |
     |================================|=============================|
 top |  Event flag values, 0 = query  | Event flag values           |
     |  -ve = unset event             |                             |
     |--------------------------------|-----------------------------|
     |  User number (-ve = all)       |                             |
     |================================|=============================|

 Negative user number is not meaningful for query.
 STATUS() = 0 if user found, non-zero if user not found
 */

  DESCRIPTOR *descr;
  int32_t flags;
  int user;
  USER_ENTRY *uptr;
  int16_t i;

  /* Get flag values */

  descr = e_stack - 1;
  GetInt(descr);
  flags = descr->data.value;

  /* Get user number */

  descr = e_stack - 2;
  GetInt(descr);
  user = descr->data.value;
  k_pop(1);

  process.status = 1;

  StartExclusive(SHORT_CODE, 46);
  for (i = 1; i <= sysseg->max_users; i++) {
    uptr = UPtr(i);
    if ((uptr->uid == user) || (user < 0)) {
      if (flags > 0)
        uptr->events |= flags;
      else if (flags < 0)
        uptr->events &= ~-flags;
      descr->data.value = uptr->events;
      process.status = 0;
      if (user > 0)
        break;
    }
  }
  EndExclusive(SHORT_CODE);
}

/* ======================================================================
   op_setflags()  -  SETFLAGS opcode  - Set opcode_flags                  */

void op_setflags() {
  register u_int16_t flags;

  flags = *(pc++);
  flags |= *(pc++) << 8;

  process.op_flags |= flags;
}

/* ======================================================================
   op_userno()  -  USERNO  -  Get user number                             */

void op_userno() {
  /* Stack:

     |================================|=============================|
     |            BEFORE              |           AFTER             |
     |================================|=============================|
 top |                                |  User no                    |
     |================================|=============================|
 */

  InitDescr(e_stack, INTEGER);
  (e_stack++)->data.value = process.user_no;
}

/* ======================================================================
   run_exe()  -  Run executable from SD session                           */

Private bool run_exe(char *exe_name, char *cmd_line) {
  //* NIX implementation to follow
  process.status = ER_FAILED;
  return FALSE;
}

/* END-CODE */
