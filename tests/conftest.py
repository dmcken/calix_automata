'''Shared pytest fixtures.

Everything here is synthetic: documentation-range addresses (192.0.2.0/24),
made-up ONT IDs, MACs and subscriber data, shaped like replies captured
from a real E7-20 on release 3.4 - this is a public repository.
'''
import os
import pathlib
import stat
import sys
import textwrap

import pytest

FIXTURES_DIR = pathlib.Path(__file__).parent / 'fixtures'
NS = 'http://calix.com/e7-20/3.4.60/config'


def page(children, more=False):
    '''An rpc-reply listing System children, optionally ending in <more/>.'''
    return ('<rpc-reply xmlns="urn:ietf:params:netconf:base:1.0"><data><top><object>'
            '<type>System</type><id></id><children>' + children + ('<more/>' if more else '')
            + '</children></object></top></data></rpc-reply>')


def ont_child(ont_id, mac, card=11, port=3):
    return (f'<child><type>Ont</type><id><ont>{ont_id}</ont></id><onu-mac>{mac}</onu-mac>'
            f'<linked-pon><type>GponPort</type><id><shelf>1</shelf><card>{card}</card>'
            f'<gponport>{port}</gponport></id></linked-pon></child>')


def rpc_error(message):
    return ('<rpc-reply xmlns="urn:ietf:params:netconf:base:1.0"><rpc-error>'
            '<error-type>application</error-type><error-tag>operation-failed</error-tag>'
            f'<error-severity>error</error-severity><error-message>{message}</error-message>'
            '</rpc-error></rpc-reply>')


@pytest.fixture
def fixture_text():
    def _load(name):
        return (FIXTURES_DIR / name).read_text(encoding='utf-8')
    return _load


@pytest.fixture
def fake_ssh(tmp_path):
    '''Factory: fake_ssh(replies, password='secret') -> path of an executable
    that stands in for OpenSSH. It checks the password it gets from
    SSH_ASKPASS, sends a Calix hello, answers each RPC with the next reply
    (any <close-session/> gets <ok/>), and logs the RPCs it received to
    <tmp>/rpcs.log, one per line.'''
    def _make(replies, password='secret'):
        script = tmp_path / 'ssh'
        script.write_text(textwrap.dedent(f'''\
            #!{sys.executable}
            import os, subprocess, sys
            EOM = b']]>]]>'
            replies = {list(replies)!r}
            log = open({str(tmp_path / 'rpcs.log')!r}, 'a')
            got = subprocess.run([os.environ['SSH_ASKPASS']],
                                 capture_output=True, text=True).stdout.strip()
            if got != {password!r}:
                sys.stderr.write('user@host: Permission denied (password).\\n')
                sys.exit(255)
            out = sys.stdout.buffer
            out.write(b'<hello xmlns="urn:ietf:params:netconf:base:1.0"><capabilities>'
                      b'<capability>urn:ietf:params:netconf:base:1.0</capability>'
                      b'<capability>{NS}</capability></capabilities>'
                      b'<session-id>1</session-id></hello>' + EOM)
            out.flush()
            buf = b''
            while True:
                chunk = os.read(0, 65536)
                if not chunk:
                    break
                buf += chunk
                while EOM in buf:
                    msg, buf = buf.split(EOM, 1)
                    if b'<rpc' not in msg:
                        continue
                    log.write(msg.decode() + '\\n'); log.flush()
                    if b'<close-session/>' in msg:
                        out.write(b'<rpc-reply xmlns="urn:ietf:params:netconf:base:1.0">'
                                  b'<ok/></rpc-reply>' + EOM)
                        out.flush()
                        sys.exit(0)
                    out.write(replies.pop(0).encode() + EOM)
                    out.flush()
            '''))
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        return str(script)
    return _make


@pytest.fixture
def rpc_log(tmp_path):
    def _read():
        path = tmp_path / 'rpcs.log'
        return path.read_text().splitlines() if path.exists() else []
    return _read


@pytest.fixture(autouse=True)
def _no_display(monkeypatch):
    monkeypatch.delenv('DISPLAY', raising=False)
    os.environ.pop('CALIX_AUTOMATA_ASKPASS_PASSWORD', None)
