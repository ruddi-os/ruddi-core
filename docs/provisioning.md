# First setup, factory reset and recovery

## First start

The device gets an address by DHCP, answers DNS, and waits for its first
administrator. So that nobody else on the network can take it over first, the
setup page asks for a **setup code**. The code is shown

- on a connected screen and the serial console, above the login prompt,
- in `setup-code.txt` on the card's boot partition (the one that any computer
  can open),
- by `ruddictl setup`, for root.

After five wrong codes there is a pause of one minute, which doubles up to 15
minutes. When the administrator exists, every copy of the code is removed.

## provision.toml: setup without the web page

Put a file `provision.toml` on the boot partition before the first start. It
takes everything that `config.toml` does, and two things that the config never
holds: the administrator and the Wi-Fi passphrase. All of it is optional.

```toml
[system]
hostname = "dns1"
timezone = "Europe/Helsinki"

[admin]
username = "admin"                  # this is the default
password = "at least 12 characters"
# or, so that the password is not on the card:
# password_hash = "$argon2id$v=19$m=19456,t=2,p=1$..."

[network.wifi]
ssid = "MyNetwork"
country = "FI"
passphrase = "..."

[ssh]
enabled = true                      # with a key, or:
authorized_keys = ["ssh-ed25519 AAAA... me@laptop"]
# password_login = true             # SSH with the administrator's password
```

The whole file is checked first. If anything in it is wrong, nothing is used,
the reasons are in `provision-error.txt` next to it, and the setup code is
shown as usual. If it is right, it is applied, overwritten with zeros and
removed. SD cards can keep old copies of overwritten data in places that only
special equipment reads, so use `password_hash` when that matters, or change
the password later.

With an `[admin]` section the setup page is skipped. On a device that is set
up already the file is not used (and `provision-error.txt` says so). A factory
reset makes the device look at it again.

## Factory reset

Erases every setting, account, key, list and the query history. The slots,
RAUC's own state, the saved clock and the update history stay. Any of:

- the web interface, or `ruddictl factory-reset --yes`; both can keep the
  network settings (`--keep-network`), so that a device without a screen is
  still found at the same address,
- an empty file `factory-reset` (or `factory-reset.txt`) on the boot
  partition,
- the reset button, if there is one: hold it for 10 seconds until the LED
  flickers fast, then let go. Off by default. Set
  `system.reset_button_gpio = 17` and connect a push button between header
  pins 11 (GPIO 17) and 9 (ground). The pin must be seen open first, and a
  button held for more than a minute is taken for a stuck one.

The erasing happens at the start after it, before any service runs. If the
data partition cannot be erased file by file, it is formatted.

A reset does not overwrite the card. Before you give a device away, write a
new image to the card.

## Damaged data partition

The image checks and repairs the file system at every start. If `/data` still
cannot be mounted, `ruddi-sysd provision` repairs it again. If that fails too,
it copies the settings, accounts, keys, leases and update state into memory,
makes a new file system, puts them back, and raises `data_recreated`. The
query history is lost and the lists are downloaded again. If no account could
be read, the setup code is shown again. A card that cannot be read at all is
left alone; the device then runs on default settings and says
`data_unavailable`.

## Status LED

The green activity LED. `system.status_led = "off"` keeps it dark, except
while the reset button is held.

| LED | Meaning |
|---|---|
| flickers with card activity | normal |
| slow, 1 s on, 1 s off | waiting for the first setup |
| even, 4 times a second | installing an update, or checking the new release |
| 3 flashes, pause | a problem: see the diagnostics |
| 2 flashes, pause | an update did not work, the previous release runs |
| long flashes with short gaps | reset button is held down |
| very fast flicker | let go of the button now for the factory reset |

A problem is a diagnostic of the severity "error", for example a RuDDI
service that does not run, no usable `/data`, or errors on the card.

## Order at start

`ruddi-provision.service` (`ruddi-sysd provision`) runs once in every start,
after `/data` is mounted or could not be, and before the network settings are
written. It always succeeds: whatever goes wrong is logged, and the device
starts.
