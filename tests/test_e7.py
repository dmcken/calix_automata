'''Tests for calix_automata.e7 - no live devices touched.

Most tests swap E7Client.rpc for canned replies; the transport tests run the
real client against a fake `ssh` executable (see conftest.fake_ssh).
'''
import os
import xml.etree.ElementTree as ET

import pytest
from conftest import NS, ont_child, page, rpc_error

from calix_automata import E7Client, exceptions, normalize_mac
from calix_automata.e7 import object_fields


def client_with(replies):
    '''E7Client whose rpc() returns `replies` in order; records request bodies.'''
    client = E7Client('192.0.2.10', 'user', 'secret')
    client.config_ns = NS
    sent = []

    def fake_rpc(body):
        sent.append(body)
        reply = ET.fromstring(replies.pop(0))
        for e in reply.iter():
            if e.tag.endswith('error-message'):
                raise exceptions.NetconfError(e.text, client.host)
        return reply

    client.rpc = fake_rpc
    return client, sent


# -- helpers -----------------------------------------------------------------

@pytest.mark.parametrize('value, expected', [
    ('02-00-5E-00-10-01', '02005e001001'),
    ('02:00:5e:00:10:01', '02005e001001'),
    ('02005E001001', '02005e001001'),
    ('00:00:00:00:00:00', None),     # ONT never ranged
    ('not a mac', None),
    ('', None),
    (None, None),
])
def test_normalize_mac(value, expected):
    assert normalize_mac(value) == expected


def test_object_fields_flattens_references(fixture_text):
    root = ET.fromstring(fixture_text('ont_config.xml'))
    obj = next(e for e in root.iter() if e.tag.endswith('object'))
    fields = object_fields(obj)
    assert fields['ont'] == '1001'
    assert fields['pon'] == '11/3'
    assert fields['ontprof'] == '844G'
    assert fields['pwe3prof'] == 'system-default'
    assert fields['descr'] == 'Example Subscriber'
    assert 'type' not in fields


# -- object access -------------------------------------------------------------

def test_get_ont_merges_config_and_state(fixture_text):
    client, sent = client_with([fixture_text('ont_config.xml'), fixture_text('ont_state.xml')])
    ont = client.get_ont(1001)
    assert ont['ont'] == '1001'
    assert ont['subscr-id'] == '001001'
    assert ont['opt-sig-lvl'] == '-22.000'
    assert ont['onu-mac'] == '02:00:5e:00:10:01'
    assert sent[0].startswith('<get-config><source><running/></source><filter type="subtree">')
    wanted = '<object><type>Ont</type><id><ont>1001</ont></id></object>'
    assert f'<top xmlns="{NS}">{wanted}</top>' in sent[0]
    assert sent[1].startswith('<get><filter type="subtree">')


def test_get_ont_missing_returns_empty():
    client, sent = client_with([rpc_error('Object not found')])
    assert client.get_ont('999999') == {}
    assert len(sent) == 1          # no state request for a missing ONT


def test_other_rpc_errors_raise():
    client, _ = client_with([rpc_error('attr-list value not provided')])
    with pytest.raises(exceptions.NetconfError) as info:
        client.get_ont(1)
    assert info.value.message == 'attr-list value not provided'


OK = '<rpc-reply xmlns="urn:ietf:params:netconf:base:1.0"><ok/></rpc-reply>'


def test_reset_ont_sends_action():
    client, sent = client_with([OK])
    assert client.reset_ont('1001') is True
    assert sent == ['<action><action-type>reset-ont</action-type><action-args>'
                    '<object><type>Ont</type><id><ont>1001</ont></id></object>'
                    '</action-args></action>']


def test_reset_ont_missing_returns_false():
    client, _ = client_with([rpc_error('ONT not found.')])
    assert client.reset_ont(999999) is False


def test_reset_ont_other_errors_raise():
    client, _ = client_with([rpc_error('Permission denied')])
    with pytest.raises(exceptions.NetconfError):
        client.reset_ont(1001)


def test_reset_ont_rejects_non_numeric_id():
    client, sent = client_with([])
    with pytest.raises(ValueError):
        client.reset_ont('1</ont><x>')
    assert sent == []


def test_list_children_follows_pagination():
    client, sent = client_with([
        page(ont_child(1, '02:00:5e:00:00:01') + ont_child(2, '02:00:5e:00:00:02'), more=True),
        page(ont_child(3, '02:00:5e:00:00:03', card=10, port=16)),
    ])
    children = client.list_children('Ont', 'ont', ('onu-mac', 'linked-pon'), state=True)
    assert list(children) == ['1', '2', '3']
    assert children['3']['pon'] == '10/16'
    assert '<after>' not in sent[0]
    assert '<after><type>Ont</type><id><ont>2</ont></id></after>' in sent[1]
    assert '<attr-list>onu-mac linked-pon</attr-list>' in sent[0]


def test_ont_index_skips_unranged_onts():
    onts = ont_child(1, '02:00:5e:00:00:01') + ont_child(2, '00:00:00:00:00:00')
    client, _ = client_with([page(onts)])
    assert client.ont_index() == {'02005e000001': '1'}


def test_list_onts_merges_config_and_state_pages():
    cfg = page('<child><type>Ont</type><id><ont>1</ont></id><subscr-id>S1</subscr-id></child>'
               '<child><type>Ont</type><id><ont>2</ont></id><subscr-id>S2</subscr-id></child>')
    state = page(ont_child(1, '02:00:5e:00:00:01'))      # ONT 2 has no state yet
    client, sent = client_with([cfg, state])
    onts = client.list_onts()
    assert onts[0] == {'ont': '1', 'subscr-id': 'S1', 'onu-mac': '02:00:5e:00:00:01', 'pon': '11/3'}
    assert onts[1] == {'ont': '2', 'subscr-id': 'S2'}
    assert sent[0].startswith('<get-config>') and sent[1].startswith('<get>')


def test_find_ont_by_mac(fixture_text):
    client, _ = client_with([
        page(ont_child(1001, '02:00:5e:00:10:01')),
        fixture_text('ont_config.xml'), fixture_text('ont_state.xml'),
    ])
    assert client.find_ont_by_mac('02-00-5E-00-10-01')['subscr-id'] == '001001'


def test_find_ont_by_mac_not_found():
    client, _ = client_with([page(ont_child(1001, '02:00:5e:00:10:01'))])
    assert client.find_ont_by_mac('02:00:5e:ff:ff:ff') is None
    assert client.find_ont_by_mac('junk') is None


# -- transport (fake ssh) ------------------------------------------------------

def test_session_over_fake_ssh(fake_ssh, rpc_log, fixture_text):
    ssh = fake_ssh([fixture_text('ont_config.xml'), fixture_text('ont_state.xml')])
    with E7Client('192.0.2.10', 'user', 'secret', timeout=10, ssh=ssh) as e7:
        assert e7.config_ns == NS
        ont = e7.get_ont(1001)
    assert ont['range-length'] == '13474'
    rpcs = rpc_log()
    assert len(rpcs) == 3 and '<close-session/>' in rpcs[-1]
    assert 'CALIX_AUTOMATA_ASKPASS_PASSWORD' not in os.environ   # only in ssh's own environment


def test_wrong_password_over_fake_ssh(fake_ssh):
    ssh = fake_ssh([], password='something-else')
    with pytest.raises(exceptions.WrongPassword):
        E7Client('192.0.2.10', 'user', 'secret', timeout=10, ssh=ssh).connect()


def test_missing_ssh_binary():
    with pytest.raises(exceptions.DeviceUnavailable):
        E7Client('192.0.2.10', 'user', 'secret', ssh='/nonexistent/ssh').connect()


def test_read_times_out():
    client = E7Client('192.0.2.10', 'user', 'secret', timeout=0.2)
    read_fd, write_fd = os.pipe()
    os.write(write_fd, b'<a/>]]>]]><b/>]]>]]><partial')

    class Proc:
        stdout = os.fdopen(read_fd, 'rb')
        stderr = None
    client._proc = Proc()
    try:
        assert client._read_message() == '<a/>'
        assert client._read_message() == '<b/>'
        with pytest.raises(exceptions.DeviceUnavailable):
            client._read_message()
    finally:
        Proc.stdout.close()
        os.close(write_fd)
        client._proc = None
