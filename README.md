# Calix Automations

Automate Calix E7 OLTs (E7-2 / E7-20, release 3.x) over their NETCONF
interface.

## Modules / Hardware Platforms

- `E7Client` - E7-20 release 3.4 verified against a real chassis; E7-2
  should behave the same (same release train, the namespace is read from the
  device's hello) but is not yet verified.

List ONTs, look one up by ID or ONU MAC, and read its configuration plus
live state (status, optical levels, range, bit error rates, uptime,
firmware, alarm counts); reboot an ONT with `reset_ont()`. Generic
`get_object()` / `list_children()` / `rpc()` are available for anything
else the object model exposes. No provisioning or upgrade support yet.

## Requirements

- Python 3.10+, standard library only.
- An OpenSSH client (`ssh`) on PATH that still supports the E7's legacy
  algorithms (see below). OpenSSH 8.x and 9.x do; POSIX only.

### Why the system ssh, not Paramiko

With "SSH legacy algorithms" enabled (`show ssh-legacy-algorithms` in the
CLI; the default on 3.x releases) the E7's SSH server offers only:

| | |
|---|---|
| Key exchange | diffie-hellman-group1-sha1 |
| Host key | ssh-rsa |
| Cipher | 3des-cbc |
| MAC | hmac-sha1 |

Paramiko 4+ can't negotiate that combination, so `E7Client` runs `ssh -s
<host> netconf` with those algorithms re-enabled for that one connection
and talks NETCONF over its stdin/stdout (plain pipes - a pty would hold
the newline-less NETCONF frames). The password is handed over through
`SSH_ASKPASS` from an environment variable of the ssh process only, never
on a command line or on disk.

Host keys are not checked unless you pass `known_hosts=`.

## NETCONF notes (E7 release 3.4)

Useful if you call `rpc()` / `get_object()` yourself:

- The hello announces `http://calix.com/e7-20/<release>/config` (also
  `/stats` and `/admin`) and `writable-running`; there is no YANG/
  get-schema. Requests are subtree filters of `<top><object><type>..</type>
  <id>..</id></object></top>` in the config namespace.
- `<get-config>` returns configuration, `<get>` returns live state. Both
  require a filter.
- Listing children (`<children><type>Ont</type>`) requires an
  `<attr-list>`; in `<get>` it may only contain state attributes.
- Replies are paginated (a few KB each). `<more/>` at the end of
  `<children>` means repeat the request with
  `<after><type>Ont</type><id><ont>LAST</ont></id></after>`. Neither
  `<get-more/>` nor bare `<more/>` operations exist.
- A missing object is an `<rpc-error>` "Object not found" (returned as an
  empty dict by `get_object()` / `get_ont()`).
- Operations are `<action><action-type>NAME</action-type><action-args>
  ...</action-args></action>`; an unknown NAME is "Unknown action-type".
  `reset-ont` takes `<object><type>Ont</type><id><ont>ID</ont></id>
  </object>` and answers "ONT not found." for an unknown ID (`reset_ont()`
  returns False then).

## Install

```sh
pip install "calix_automata @ git+https://github.com/dmcken/calix_automata.git@v0.2.0"
```

## Running tests

Pure unit tests - no live devices touched. The transport tests run the
client against a fake `ssh` executable.

```sh
uv sync --group dev  # or: pip install -e .[test]
uv run pytest        # or: pytest
```

## Examples

List ONTs with their received optical level:
```python
import calix_automata

with calix_automata.E7Client('192.0.2.10', 'user', 'password') as e7:
    for ont in e7.list_onts():
        print(ont['ont'], ont['pon'], ont.get('onu-mac'), ont.get('opt-sig-lvl'), ont.get('op-stat'))
```

Look up one ONT by its ONU MAC (any common format):
```python
with calix_automata.E7Client('192.0.2.10', 'user', 'password') as e7:
    ont = e7.find_ont_by_mac('02-00-5E-00-10-01')
    if ont:
        print(ont['subscr-id'], ont['opt-sig-lvl'], ont['range-length'], ont['op-stat'])
```

Reboot an ONT (interrupts the subscriber's service for a minute or two):
```python
with calix_automata.E7Client('192.0.2.10', 'user', 'password') as e7:
    if not e7.reset_ont(1001):
        print('no such ONT')
```

ONT dicts use the E7's own attribute names, values as strings exactly as
sent (`'opt-sig-lvl': '-22.000'` dBm, `'fe-opt-lvl': 'na'` when unknown,
`'uptime'` in seconds (not the ONT's own uptime - it keeps counting
through `reset_ont()`), `'response-time'` in ns, bit error rates as the
exponent n of 10^-n), plus `ont` (ID) and `pon` ("card/port").

Errors are `calix_automata.exceptions.WrongPassword`, `DeviceUnavailable`
(unreachable, timed out, connection dropped) and `NetconfError` (the device
rejected a request), all subclasses of `CalixError`.
