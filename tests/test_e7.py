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


# -- discovered ONTs ------------------------------------------------------------

def disc_child(serno, mac, ont=None, card=11, port=2):
    prov = (f'<ont>{ont}</ont><subscr-id>{ont:06d}</subscr-id><descr>Example</descr>'
            '<ontprof><type>OntProf</type><id><ontprof name="844G">157</ontprof></id></ontprof>'
            if ont else '<ont></ont><subscr-id></subscr-id><descr></descr><ontprof></ontprof>')
    return (f'<child><type>DiscOnt</type><id><discont>CXNK{serno}</discont></id>'
            f'<vendor>CXNK</vendor><model>844G-1</model><onu-mac>{mac}</onu-mac>'
            f'<pon><type>GponPort</type><id><shelf>1</shelf><card>{card}</card>'
            f'<gponport>{port}</gponport></id></pon>{prov}</child>')


def test_discovered_onts_splits_serial_and_flags_unprovisioned():
    client, sent = client_with([page(disc_child('0a0b0c', '02:00:5e:00:10:01', ont=1001)
                                     + disc_child('0D0E0F', '02:00:5e:00:10:02'))])
    found = client.discovered_onts()
    assert sent[0].startswith('<get>') and '<type>DiscOnt</type>' in sent[0]
    assert found[0]['serno'] == '0a0b0c' and found[0]['vendor'] == 'CXNK'
    assert found[0]['ont'] == '1001' and found[0]['ontprof'] == '844G'
    assert found[0]['pon'] == '11/2'
    assert found[1]['serno'] == '0d0e0f' and found[1]['ont'] is None


# -- configuration changes -------------------------------------------------------

def ref_page(obj_type, names, more=False):
    tag = obj_type.lower()
    kids = ''.join(f'<child><type>{obj_type}</type><id><{tag} name="{n}">{i}</{tag}></id></child>'
                   for i, n in names)
    return page(kids, more=more)


def test_ref_id_pages_and_caches():
    client, sent = client_with([
        ref_page('OntProf', [(101, '710'), (102, '710G')], more=True),
        ref_page('OntProf', [(157, '844G')]),
    ])
    assert client.ref_id('OntProf', '844G') == '157'
    assert client.ref_id('OntProf', '710') == '101'          # cached: no new request
    assert len(sent) == 2
    assert '<after><type>OntProf</type><id><ontprof>102</ontprof></id></after>' in sent[1]


def test_ref_id_unknown_name():
    client, _ = client_with([ref_page('BwProf', [(1, 'Fast')])])
    with pytest.raises(exceptions.NotFound):
        client.ref_id('BwProf', 'Slow')


def test_create_ont_sends_escaped_create():
    client, sent = client_with([ref_page('OntProf', [(157, '844G')]), OK])
    client.create_ont(1001, 'A0B0C0', '844G', subscr_id='001001', descr='Smith & <Co>')
    assert sent[1] == (
        '<edit-config><target><running/></target><config>'
        f'<top xmlns="{NS}"><object operation="create"><type>Ont</type><id><ont>1001</ont></id>'
        '<admin>enabled</admin><serno>a0b0c0</serno>'
        '<ontprof><type>OntProf</type><id><ontprof>157</ontprof></id></ontprof>'
        '<subscr-id>001001</subscr-id><descr>Smith &amp; &lt;Co&gt;</descr>'
        '</object></top></config></edit-config>')


def test_create_ont_existing_raises_already_exists():
    client, _ = client_with([ref_page('OntProf', [(157, '844G')]),
                             rpc_error('ONT already exists.')])
    with pytest.raises(exceptions.AlreadyExists):
        client.create_ont(1001, 'a0b0c0', '844G')


@pytest.mark.parametrize('serno', ['', 'xyz123', '123456789', 'a0b0c0</serno>'])
def test_create_ont_rejects_bad_serial(serno):
    client, sent = client_with([])
    with pytest.raises(ValueError):
        client.create_ont(1001, serno, '844G')
    assert sent == []


def test_create_eth_svc_defaults_to_rg_port():
    client, sent = client_with([
        ref_page('SvcTagAction', [(1, 'Tag_Data_v0100')]),
        ref_page('BwProf', [(7, 'BW 1G')]),
        OK,
    ])
    client.create_eth_svc(1001, 'Data1', 'Tag_Data_v0100', 'BW 1G')
    assert ('<object operation="create"><type>EthSvc</type><id><ont>1001</ont><ontslot>8</ontslot>'
            '<ontethany>1</ontethany><ethsvc name="Data1">1</ethsvc></id><admin>enabled</admin>'
            '<tag-action><type>SvcTagAction</type><id><svctagaction>1</svctagaction></id></tag-action>'
            '<bw-prof><type>BwProf</type><id><bwprof>7</bwprof></id></bw-prof></object>') in sent[2]


def test_create_eth_svc_existing_raises_already_exists():
    client, _ = client_with([
        ref_page('SvcTagAction', [(1, 'T')]), ref_page('BwProf', [(1, 'B')]),
        rpc_error('Ethernet service already exists.'),
    ])
    with pytest.raises(exceptions.AlreadyExists):
        client.create_eth_svc(1001, 'Data1', 'T', 'B')


def test_set_eth_svc_admin_and_deletes():
    client, sent = client_with([OK, OK, OK, OK])
    client.set_eth_svc_admin(1001, False)
    client.set_ont_serial(1001, 'D0E0F0')
    client.delete_eth_svc(1001)
    client.delete_ont(1001)
    svc_id = ('<id><ont>1001</ont><ontslot>8</ontslot><ontethany>1</ontethany>'
              '<ethsvc>1</ethsvc></id>')
    assert (f'<object operation="merge"><type>EthSvc</type>{svc_id}'
            '<admin>disabled</admin></object>') in sent[0]
    assert ('<object operation="merge"><type>Ont</type><id><ont>1001</ont></id>'
            '<serno>d0e0f0</serno></object>') in sent[1]
    assert f'<object operation="delete"><type>EthSvc</type>{svc_id}</object>' in sent[2]
    assert '<object operation="delete"><type>Ont</type><id><ont>1001</ont></id></object>' in sent[3]


def children_reply(obj_type, id_xml, kids):
    return ('<rpc-reply xmlns="urn:ietf:params:netconf:base:1.0"><data><top><object>'
            f'<type>{obj_type}</type><id>{id_xml}</id><children>'
            + ''.join(f'<child><type>{t}</type><id>{i}</id></child>' for t, i in kids)
            + '</children></object></top></data></rpc-reply>')


def test_ont_services_walks_slots_and_ports():
    ont = '<ont>1001</ont>'
    rg = f'{ont}<ontslot>8</ontslot><ontrg>1</ontrg>'
    pots = f'{ont}<ontslot>6</ontslot><ontpots>1</ontpots>'
    svc = (f'{ont}<ontslot>8</ontslot><ontethany>1</ontethany>'
           '<ethsvc name="Data1">1</ethsvc>')
    svc_obj = ('<rpc-reply xmlns="urn:ietf:params:netconf:base:1.0"><data><top><object>'
               f'<type>EthSvc</type><id>{svc}</id><admin>enabled</admin>'
               '<tag-action><type>SvcTagAction</type><id><svctagaction name="Tag_Data_v0100">1'
               '</svctagaction></id></tag-action><bw-prof><type>BwProf</type><id>'
               '<bwprof name="BW 1G">7</bwprof></id></bw-prof><descr/><out-tag>none</out-tag>'
               '</object></top></data></rpc-reply>')
    client, _ = client_with([
        children_reply('Ont', ont, [('OntIpHost', f'{ont}<ontiphost>1</ontiphost>'),
                                    ('OntSlot', f'{ont}<ontslot>6</ontslot>'),
                                    ('OntSlot', f'{ont}<ontslot>8</ontslot>')]),
        children_reply('OntSlot', f'{ont}<ontslot>6</ontslot>', [('OntPots', pots)]),
        rpc_error('Children type is not a child of object type'),        # POTS: no services
        children_reply('OntSlot', f'{ont}<ontslot>8</ontslot>', [('OntRg', rg)]),
        children_reply('OntRg', rg, [('EthSvc', svc)]),
        svc_obj,
    ])
    services = client.ont_services(1001)
    assert services == [{
        'slot': '8', 'port': '1', 'index': '1', 'name': 'Data1', 'port_type': 'OntRg',
        'admin': 'enabled', 'tag-action': 'Tag_Data_v0100', 'bw-prof': 'BW 1G', 'descr': '',
        'out-tag': 'none', 'in-tag': '', 'mcast-prof': '',
    }]


def svc_child(ont, admin='enabled'):
    return (f'<child><type>EthSvc</type><id><ont>{ont}</ont><ontslot>8</ontslot>'
            '<ontethany>1</ontethany><ethsvc name="Data1">1</ethsvc></id>'
            f'<admin>{admin}</admin><tag-action><type>SvcTagAction</type><id>'
            '<svctagaction name="Tag_Data_v0100">1</svctagaction></id></tag-action>'
            '<bw-prof><type>BwProf</type><id><bwprof name="BW 1G">7</bwprof></id></bw-prof>'
            '</child>')


def test_list_eth_services_pages_on_full_id():
    client, sent = client_with([page(svc_child(1001) + svc_child(1002, 'disabled'), more=True),
                                page(svc_child(1003))])
    services = client.list_eth_services()
    assert [s['ont'] for s in services] == ['1001', '1002', '1003']
    assert services[1]['admin'] == 'disabled'
    assert services[0]['tag-action'] == 'Tag_Data_v0100' and services[0]['name'] == 'Data1'
    assert ('<after><type>EthSvc</type><id><ont>1002</ont><ontslot>8</ontslot>'
            '<ontethany>1</ontethany><ethsvc>1</ethsvc></id></after>') in sent[1]


def test_ont_services_missing_ont():
    client, _ = client_with([rpc_error('Object not found')])
    assert client.ont_services(999999) == []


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
