# Signing in on the screen and over SSH

`ruddi-login` lets administrators in with the user name, the password and the
two-factor code of the web interface: on the device's own screen (or a serial
line) and, if it is turned on, over SSH. They get root's shell. There are no
other passwords to set or to forget.

It works while the web interface does not, because that is when somebody needs
it: it reads `/data/api/accounts.json` itself.

## Who gets in where

| | On the screen | Over SSH |
|---|---|---|
| Administrator | always | while `[ssh] password_login` is on |
| Read-only account | no | no |
| `root` with a key from `[ssh] authorized_keys` | | while `[ssh] enabled` is on |
| `root` with a password | no | no |

- **SSH is off** on a new device. Turning it on, with a key or with passwords,
  needs the password again in the web interface ([apid.md](apid.md)).
- Keys keep working next to passwords, with the user `root`, and ask for
  nothing more. They are the better way: nobody can guess one.
- The screen has no switch: whoever stands in front of the device can take the
  card out as well.
- A development image also lets `root` in on the screen without a password. In
  a release that account is locked.

## Two-factor codes

With two-factor sign-in the code is asked after the password. A recovery code
works too, and is used up. On a Pi without a clock that has not reached a time
server yet, only recovery codes work.

Over SSH the code is asked in the terminal. `ssh anna@ruddi.local reboot` and
`scp` have none, so for such an account they are refused with a hint: use
`ssh -t`, or a key.

## Wrong tries

The limits are those of the web interface: five free tries from one address,
then a wait that doubles from 30 s to 15 minutes, and 50 wrong tries an hour
for one name, except from an address that signed in with it before. The screen
counts as one address. The counts are in RAM (`/run/ruddi-login`), apart from
those of the web interface, and a restart forgets them.

Only one password is checked at a time. A check needs 19 MiB, and thirty at
once would leave a Pi 1 without memory for DNS.

The journal has who signed in, from where, and wrong tries without the name,
because people type a password there more often than one thinks.

## How it works

`ruddi-login` is one program that others start:

| Started as | By | Does |
|---|---|---|
| `ruddi-login console -- NAME` | `agetty` | asks for the password and the code, becomes the shell |
| `ruddi-login pam` | the SSH server, through PAM's `pam_exec` | checks a password; the exit status is the answer |
| `ruddi-login users` | `ruddi-ssh.service`, `ruddi-login-users.path` | tells the system the names |
| `ruddi-login [-c COMMAND]` | the SSH server, as the shell of the account | asks for the code, becomes the shell |

- The SSH server knows only users of the system. So `ruddi-login users` writes
  a record for each administrator to `/run/userdb`, which `nss-systemd` reads:
  another name of root, with `ruddi-login` as its shell. There are none while
  SSH takes no passwords. `ruddi-login-users.path` notices a new
  administrator.
- The code cannot be asked together with the password: `pam_exec` answers one
  question. The shell of the account asks for it, before anything else runs. An
  administrator with the name of a system user, such as `root`, would have
  another shell, so with two-factor sign-in that name is refused over SSH.
- Whether SSH takes passwords is checked again for each one, not only when the
  server starts.
- The program runs as root, since it becomes root's shell. It reads and writes
  the accounts in a thread that has only the rights of `ruddi-api`.

## Ending a sign-in

Someone who is signed in stays so when the account is removed or gets another
password, as is usual for a shell. Turning SSH off, or turning passwords on or
off, ends every SSH session.

## Locked out

`ruddictl set-password` and `ruddictl disable-2fa` need a shell. Without one,
a factory reset is the way back ([provisioning.md](provisioning.md)).
