'''Calix E7 OLT (E7-2 / E7-20, release 3.x) over NETCONF.

The E7 exposes NETCONF 1.0 (``]]>]]>`` framing) on port 830 with Calix's own
object model rather than YANG. The hello announces namespaces like
``http://calix.com/e7-20/3.4.60/config`` (also ``/stats`` and ``/admin``),
and every request is a subtree filter of the form::

    <top xmlns="http://calix.com/e7-20/<release>/config">
      <object><type>Ont</type><id><ont>1001</ont></id></object>
    </top>

What this module relies on, as observed on E7-20 release 3.4:

- ``<get-config>`` returns configuration (subscriber ID, description, PON
  port, thresholds); ``<get>`` returns live state (ONU MAC, optical levels,
  range, uptime, alarm counts). Both need a filter.
- Listing the children of an object (e.g. every ONT under ``System``) needs
  an explicit ``<attr-list>``, and in ``<get>`` that list may only name state
  attributes (configuration attributes are rejected).
- Replies are paginated at a few KB. A reply whose ``<children>`` ends in
  ``<more/>`` is continued by repeating the request with
  ``<after><type>Ont</type><id><ont>LAST</ont></id></after>`` under
  ``<children>``.
- Looking up an object that doesn't exist is an ``<rpc-error>`` with the
  message "Object not found".
- Operations are ``<action><action-type>NAME</action-type><action-args>
  ...</action-args></action>`` RPCs; an unknown NAME gives "Unknown
  action-type". ``reset-ont`` takes ``<object>`` naming the ONT and answers
  "ONT not found." for an unknown ID.

Transport: with "SSH legacy algorithms" enabled (the default on these
releases) the E7's SSH server only offers diffie-hellman-group1-sha1,
ssh-rsa host keys, 3des-cbc and hmac-sha1. Paramiko 4+ can't negotiate
those, so this drives the system OpenSSH client (``ssh``) with the legacy
algorithms re-enabled, over plain pipes: a pty would line-buffer the
newline-less NETCONF frames. The password reaches ssh through SSH_ASKPASS
reading an environment variable, so it never appears on a command line or
on disk. POSIX only.
'''
from __future__ import annotations

import logging
import os
import re
import select
import shutil
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET

from .exceptions import DeviceUnavailable, NetconfError, WrongPassword

logger = logging.getLogger(__name__)

EOM = b']]>]]>'
NETCONF_NS = 'urn:ietf:params:netconf:base:1.0'
ASKPASS_ENV = 'CALIX_AUTOMATA_ASKPASS_PASSWORD'

SSH_LEGACY_OPTIONS = (
    '-o', 'KexAlgorithms=+diffie-hellman-group1-sha1',
    '-o', 'HostKeyAlgorithms=+ssh-rsa',
    '-o', 'Ciphers=+3des-cbc',
    '-o', 'MACs=+hmac-sha1',
    '-o', 'LogLevel=ERROR',
    '-o', 'PreferredAuthentications=password,keyboard-interactive',
    '-o', 'NumberOfPasswordPrompts=1',
    '-o', 'PubkeyAuthentication=no',
    '-o', 'BatchMode=no',
)

# Attributes fetched for ONT listings and lookups. Configuration and state
# are separate requests: <get>'s attr-list rejects configuration attributes.
ONT_CONFIG_ATTRS = (
    'subscr-id', 'descr', 'serno', 'reg-id', 'linked-pon', 'admin',
    'low-rx-opt-pwr-ne-thresh', 'high-rx-opt-pwr-ne-thresh',
)
ONT_STATE_ATTRS = (
    'op-stat', 'derived-states', 'model', 'vendor', 'onu-mac', 'mta-mac',
    'opt-sig-lvl', 'fe-opt-lvl', 'tx-opt-lvl', 'range-length', 'uptime',
    'curr-sw-vers', 'alt-sw-vers', 'cur-us-sdber-rate', 'cur-ds-sdber-rate',
    'response-time', 'crit', 'maj', 'min', 'warn',
)

_askpass_lock = threading.Lock()
_askpass_path: str | None = None


def _askpass() -> str:
    '''Path of a tiny SSH_ASKPASS helper that prints $CALIX_AUTOMATA_ASKPASS_PASSWORD.

    Created once per process in a private temp directory (a packaged file
    can't be relied on to keep its executable bit). It holds no secret.
    '''
    global _askpass_path
    with _askpass_lock:
        if _askpass_path is None or not os.path.exists(_askpass_path):
            directory = tempfile.mkdtemp(prefix='calix_automata-')
            path = os.path.join(directory, 'askpass.sh')
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write(f'#!/bin/sh\nprintf "%s\\n" "${ASKPASS_ENV}"\n')
            os.chmod(path, 0o700)
            _askpass_path = path
        return _askpass_path


def _local(tag: str) -> str:
    '''Strip an ElementTree "{namespace}" prefix from a tag.'''
    return tag.rsplit('}', 1)[-1]


def normalize_mac(mac: str | None) -> str | None:
    '''Return a MAC as 12 lowercase hex digits, or None if it isn't one.

    The E7 reports ``aa:bb:cc:dd:ee:ff``; an ONT that has never ranged
    reports 00:00:00:00:00:00, which is treated as no MAC.

    >>> normalize_mac('AA-BB-CC-DD-EE-01')
    'aabbccddee01'
    '''
    digits = re.sub('[^0-9a-f]', '', (mac or '').lower())
    if len(digits) != 12 or digits == '0' * 12:
        return None
    return digits


def object_fields(node: ET.Element) -> dict:
    '''Flatten one ``<object>``/``<child>`` element into a dict of strings.

    Leaf elements keep their E7 attribute names. The object's own ``<id>``
    contributes 'ont' for ONTs; a ``linked-pon`` reference becomes 'pon' as
    "card/port"; other references (profiles) become their display name.
    '''
    fields: dict = {}
    for elem in node:
        tag = _local(elem.tag)
        if tag == 'type':
            continue
        if tag == 'id':
            ont = next((e.text for e in elem.iter() if _local(e.tag) == 'ont'), None)
            if ont is not None:
                fields['ont'] = ont
            continue
        if len(elem) == 0:
            fields[tag] = (elem.text or '').strip()
            continue
        if tag == 'linked-pon':
            parts = {_local(e.tag): e.text for e in elem.iter()}
            fields['pon'] = f"{parts.get('card')}/{parts.get('gponport')}"
            continue
        named = next((e for e in elem.iter() if e.get('name')), None)
        fields[tag] = named.get('name') if named is not None else ''
    return fields


class E7Client:
    '''One NETCONF session to a Calix E7. Use it as a context manager::

        with E7Client('192.0.2.10', 'user', 'password') as e7:
            for ont in e7.list_onts():
                print(ont['ont'], ont['onu-mac'], ont['opt-sig-lvl'])

    Host keys are not verified unless ``known_hosts`` is given.
    '''

    def __init__(self, host: str, username: str, password: str, timeout: float = 30,
                 port: int = 830, known_hosts: str | None = None, ssh: str = 'ssh'):
        '''Constructor.

        Args:
            host (str): Management address.
            username (str): E7 user.
            password (str): Its password.
            timeout (float, optional): Seconds to wait for the login and for
                each reply. Defaults to 30.
            port (int, optional): NETCONF port. Defaults to 830.
            known_hosts (str | None, optional): known_hosts file to check
                the host key against (StrictHostKeyChecking=yes). Defaults
                to None: no checking.
            ssh (str, optional): ssh binary. Defaults to 'ssh' on PATH.
        '''
        self.host = host
        self.username = username
        self.password = password
        self.timeout = timeout
        self.port = port
        self.known_hosts = known_hosts
        self.ssh = ssh
        self.config_ns: str | None = None
        self.capabilities: list[str] = []
        self._proc: subprocess.Popen | None = None
        self._buf = b''
        self._msg_id = 0

    # -- session -------------------------------------------------------------

    def __enter__(self) -> E7Client:
        self.connect()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _ssh_command(self) -> list[str]:
        if self.known_hosts:
            hostkeys = ['-o', 'StrictHostKeyChecking=yes',
                        '-o', f'UserKnownHostsFile={self.known_hosts}']
        else:
            hostkeys = ['-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null']
        return [self.ssh, *SSH_LEGACY_OPTIONS, *hostkeys,
                '-o', f'ConnectTimeout={max(1, int(self.timeout))}',
                '-p', str(self.port), '-l', self.username, '-s', self.host, 'netconf']

    def connect(self) -> None:
        '''Open the SSH NETCONF subsystem and exchange hellos.

        Raises:
            WrongPassword: the E7 rejected the login.
            DeviceUnavailable: no answer, or no Calix namespace announced.
        '''
        if shutil.which(self.ssh) is None:
            raise DeviceUnavailable(f'{self.ssh!r} not found: OpenSSH client required')
        env = dict(os.environ, SSH_ASKPASS=_askpass(), SSH_ASKPASS_REQUIRE='force',
                   DISPLAY=os.environ.get('DISPLAY', 'none'))
        env[ASKPASS_ENV] = self.password
        self._proc = subprocess.Popen(
            self._ssh_command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=env, start_new_session=True)
        try:
            hello = self._read_message()
        except DeviceUnavailable:
            self.close()
            raise
        self.capabilities = re.findall(r'<capability>\s*([^<\s]+)\s*</capability>', hello)
        self.config_ns = next(
            (c for c in self.capabilities
             if c.startswith('http://calix.com/') and c.endswith('/config')),
            None)
        if self.config_ns is None:
            self.close()
            raise DeviceUnavailable(f'{self.host}: no Calix config namespace in the NETCONF hello')
        self._send(f'<hello xmlns="{NETCONF_NS}"><capabilities>'
                   f'<capability>{NETCONF_NS}</capability></capabilities></hello>')

    def close(self) -> None:
        '''Close the NETCONF session (best effort) and stop ssh.'''
        if self._proc is None:
            return
        try:
            if self._proc.poll() is None and self.config_ns is not None:
                self._send(f'<rpc message-id="{self._msg_id + 1}" xmlns="{NETCONF_NS}">'
                           '<close-session/></rpc>')
                self._read_message(timeout=5)
        except (DeviceUnavailable, OSError):
            pass
        finally:
            if self._proc.poll() is None:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
            for stream in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
                if stream is not None:
                    stream.close()
            self._proc = None
            self.config_ns = None

    def _send(self, xml: str) -> None:
        if self._proc is None or self._proc.stdin is None:
            raise DeviceUnavailable(f'{self.host}: not connected')
        try:
            self._proc.stdin.write(xml.encode() + EOM)
            self._proc.stdin.flush()
        except BrokenPipeError as exc:
            raise DeviceUnavailable(f'{self.host}: connection closed') from exc

    def _read_message(self, timeout: float | None = None) -> str:
        '''Read one ]]>]]>-framed message.'''
        if self._proc is None or self._proc.stdout is None:
            raise DeviceUnavailable(f'{self.host}: not connected')
        deadline = time.monotonic() + (timeout or self.timeout)
        fd = self._proc.stdout.fileno()
        while EOM not in self._buf:
            remaining = deadline - time.monotonic()
            ready, _, _ = select.select([fd], [], [], max(0.0, remaining))
            if not ready:
                raise DeviceUnavailable(f'{self.host}: timed out waiting for a NETCONF reply')
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                err = ''
                if self._proc.stderr is not None:
                    err = self._proc.stderr.read().decode(errors='replace').strip()
                last = err.splitlines()[-1] if err else ''
                if 'Permission denied' in last:
                    raise WrongPassword(f'{self.host}: {last}')
                detail = f': {last}' if last else ''
                raise DeviceUnavailable(f'{self.host}: connection closed{detail}')
            self._buf += chunk
        message, self._buf = self._buf.split(EOM, 1)
        return message.decode(errors='replace')

    def rpc(self, body: str) -> ET.Element:
        '''Send one RPC and return the parsed ``<rpc-reply>``.

        Args:
            body (str): The RPC's inner XML, e.g. ``<get>...</get>``.

        Raises:
            NetconfError: the E7 answered with an <rpc-error>.
            DeviceUnavailable: transport failure.
        '''
        self._msg_id += 1
        self._send(f'<rpc message-id="{self._msg_id}" xmlns="{NETCONF_NS}">{body}</rpc>')
        reply = ET.fromstring(self._read_message())
        error = next((e for e in reply.iter() if _local(e.tag) == 'rpc-error'), None)
        if error is not None:
            msg = next((e.text for e in error.iter() if _local(e.tag) == 'error-message'), None)
            raise NetconfError(msg or 'rpc-error', self.host)
        return reply

    # -- generic object access ----------------------------------------------

    def _filter(self, inner: str, state: bool) -> str:
        op = 'get' if state else 'get-config'
        source = '' if state else '<source><running/></source>'
        return (f'<{op}>{source}<filter type="subtree"><top xmlns="{self.config_ns}">'
                f'{inner}</top></filter></{op}>')

    def get_object(self, obj_type: str, obj_id: str, state: bool = False) -> dict:
        '''Fetch one object's attributes (configuration, or live state).

        Args:
            obj_type (str): Calix object type, e.g. "Ont".
            obj_id (str): Inner ``<id>`` XML, e.g. ``<ont>1001</ont>``.
            state (bool, optional): Live state (<get>) instead of
                configuration (<get-config>). Defaults to False.

        Returns:
            dict: Flattened attributes (see object_fields); empty if the
                object doesn't exist.
        '''
        try:
            reply = self.rpc(self._filter(
                f'<object><type>{obj_type}</type><id>{obj_id}</id></object>', state))
        except NetconfError as exc:
            if exc.message == 'Object not found':
                return {}
            raise
        obj = next((e for e in reply.iter() if _local(e.tag) == 'object'), None)
        return object_fields(obj) if obj is not None else {}

    def list_children(self, child_type: str, id_tag: str, attrs: tuple[str, ...],
                      state: bool = False) -> dict[str, dict]:
        '''List every child of System of one type, following pagination.

        Args:
            child_type (str): e.g. "Ont".
            id_tag (str): The child's id element, e.g. "ont".
            attrs (tuple[str, ...]): Attributes to return (the E7 requires
                the list; with state=True only state attributes).
            state (bool, optional): Live state instead of configuration.

        Returns:
            dict[str, dict]: id -> flattened attributes.
        '''
        result: dict[str, dict] = {}
        after = ''
        while True:
            reply = self.rpc(self._filter(
                f'<object><type>System</type><id/><children><type>{child_type}</type>'
                f'{after}<attr-list>{" ".join(attrs)}</attr-list></children></object>', state))
            last = None
            for child in reply.iter():
                if _local(child.tag) != 'child':
                    continue
                fields = object_fields(child)
                last = fields.get(id_tag) or next(
                    (e.text for e in child.iter() if _local(e.tag) == id_tag), None)
                if last is not None:
                    result[last] = fields
            more = any(_local(e.tag) == 'more' for e in reply.iter())
            if not more or last is None:
                return result
            after = (f'<after><type>{child_type}</type>'
                     f'<id><{id_tag}>{last}</{id_tag}></id></after>')

    # -- ONTs -----------------------------------------------------------------

    def list_onts(self) -> list[dict]:
        '''Every provisioned ONT with its configuration and live state.

        Returns:
            list[dict]: One dict per ONT, keyed by E7 attribute name (see
                ONT_CONFIG_ATTRS / ONT_STATE_ATTRS) plus 'ont' (ID) and
                'pon' ("card/port"). Values are strings as the E7 sends them,
                e.g. 'opt-sig-lvl': '-22.000' (dBm), 'uptime': '413105' (s; not
                reset when the ONT reboots, so not the ONT's own uptime).
        '''
        config = self.list_children('Ont', 'ont', ONT_CONFIG_ATTRS)
        state = self.list_children('Ont', 'ont', ONT_STATE_ATTRS, state=True)
        return [{**config[ont_id], **state.get(ont_id, {}), 'ont': ont_id} for ont_id in config]

    def get_ont(self, ont_id: str | int) -> dict:
        '''One ONT's full configuration and live state.

        Returns:
            dict: Merged attributes (as in list_onts, but every attribute
                the E7 returns); empty if the ONT doesn't exist.
        '''
        oid = f'<ont>{int(ont_id)}</ont>'
        config = self.get_object('Ont', oid)
        if not config:
            return {}
        return {**config, **self.get_object('Ont', oid, state=True), 'ont': str(int(ont_id))}

    def ont_index(self) -> dict[str, str]:
        '''Map of ONU MAC (12 lowercase hex digits) -> ONT ID.

        Only fetches the MAC, so it's much cheaper than list_onts(). ONTs
        that have never ranged have no MAC and are left out.
        '''
        state = self.list_children('Ont', 'ont', ('onu-mac',), state=True)
        index = {}
        for ont_id, fields in state.items():
            mac = normalize_mac(fields.get('onu-mac'))
            if mac:
                index[mac] = ont_id
        return index

    def reset_ont(self, ont_id: str | int) -> bool:
        '''Reboot one ONT (``reset-ont`` action). This interrupts the
        subscriber's service until the ONT has restarted and re-ranged,
        typically a minute or two.

        Args:
            ont_id (str | int): ONT logical ID.

        Returns:
            bool: True if the E7 accepted the reset, False if no ONT has
                that ID.

        Raises:
            NetconfError: the E7 rejected the request for another reason.
        '''
        obj = f'<object><type>Ont</type><id><ont>{int(ont_id)}</ont></id></object>'
        try:
            self.rpc('<action><action-type>reset-ont</action-type>'
                     f'<action-args>{obj}</action-args></action>')
        except NetconfError as exc:
            if (exc.message or '').rstrip('.') == 'ONT not found':
                return False
            raise
        return True

    def find_ont_by_mac(self, mac: str) -> dict | None:
        '''Find an ONT by ONU MAC (any common format); full detail or None.'''
        wanted = normalize_mac(mac)
        if wanted is None:
            return None
        ont_id = self.ont_index().get(wanted)
        return self.get_ont(ont_id) if ont_id else None
