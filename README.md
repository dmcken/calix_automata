# Calix Automations

Automate Calix E7 OLTs (E7-2 / E7-20, release 3.x) over their NETCONF
interface.

## Modules / Hardware Platforms

- `E7Client` - E7-20 release 3.4 verified against a real chassis; E7-2
  should behave the same (same release train, the namespace is read from the
  device's hello) but is not yet verified.

List ONTs, look one up by ID or ONU MAC, and read its configuration plus
live state (status, optical levels, range, bit error rates, uptime,
firmware, alarm counts); reboot an ONT with `reset_ont()`. List the ONTs
each PON sees (`discovered_onts()`, provisioned or not) and Ethernet services, per ONT (`ont_services()`) or the whole OLT in one
paged listing (`list_eth_services()`). Provision: create and delete ONTs and
Ethernet services, swap an ONT's serial number, enable/disable a service.
Generic `get_object()` / `list_children()` / `edit()` / `rpc()` are
available for anything else the object model exposes. No firmware upgrade
support.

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
- Changes are `<edit-config>` on `<running/>` (no candidate datastore)
  with `operation="create|merge|delete"` on the `<object>`; they apply and
  persist immediately. References to profiles, service tag actions and
  bandwidth profiles are by numeric ID; replies add the display name as a
  `name` attribute (`<ontprof name="844G">157</ontprof>`). `ref_id()` maps
  names to IDs.
- "ONT already exists." / "Ethernet service already exists." on create
  (raised as `AlreadyExists`); an ONT with services can't be deleted until
  they are.
- Ethernet services are `EthSvc` objects addressed as
  `<ont>N</ont><ontslot>S</ontslot><ontethany>P</ontethany><ethsvc>I</ethsvc>`
  for any port type; on GigaCenter ONTs (e.g. 844G) slot 8 port 1 is the
  residential-gateway port, the default in this package.
- ONTs seen on the PONs are `DiscOnt` children of System (`<get>`), keyed
  by vendor ID + serial (`CXNK0a0b0c`), with the ONU MAC, PON port and, if
  provisioned, the ONT ID.

## Install

```sh
pip install "calix_automata @ git+https://github.com/dmcken/calix_automata.git@v0.3.1"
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

ONTs on the PONs that aren't provisioned yet:
```python
with calix_automata.E7Client('192.0.2.10', 'user', 'password') as e7:
    for ont in e7.discovered_onts():
        if ont['ont'] is None:
            print(ont['serno'], ont['model'], ont['onu-mac'], ont['pon'])
```

Provision an ONT with one data service on its residential-gateway port
(names are your OLT's own profile / tag action / bandwidth profile names):
```python
with calix_automata.E7Client('192.0.2.10', 'user', 'password') as e7:
    e7.create_ont(1001, '0a0b0c', '844G', subscr_id='001001', descr='Example Subscriber')
    e7.create_eth_svc(1001, 'Data1', 'Tag_Data_v0100', 'BW 1G')
    print(e7.ont_services(1001))
    e7.set_eth_svc_admin(1001, False)   # suspend; True to resume
    e7.set_ont_serial(1001, '0d0e0f')   # replacement ONT, same ID and services
    e7.delete_eth_svc(1001)             # deprovision: services first,
    e7.delete_ont(1001)                 # then the ONT
```

ONT dicts use the E7's own attribute names, values as strings exactly as
sent (`'opt-sig-lvl': '-22.000'` dBm, `'fe-opt-lvl': 'na'` when unknown,
`'uptime'` in seconds (not the ONT's own uptime - it keeps counting
through `reset_ont()`), `'response-time'` in ns, bit error rates as the
exponent n of 10^-n), plus `ont` (ID) and `pon` ("card/port").

Errors are `calix_automata.exceptions.WrongPassword`, `DeviceUnavailable`
(unreachable, timed out, connection dropped), `NetconfError` (the device
rejected a request; `AlreadyExists` for a create of an existing object) and
`NotFound` (no profile / tag action with that name), all subclasses of
`CalixError`.
