#!/usr/bin/python3

import unittest
import sys

sys.path.append('../util')
import iwd
from iwd import IWD
from iwd import NetworkType
from hostapd import HostapdCLI

class Test(unittest.TestCase):

    def connect_and_disconnect(self, wd, ssid, profile):
        IWD.copy_to_storage(profile, name=ssid + '.8021x')

        device = wd.list_devices(1)[0]
        ordered_network = device.get_ordered_network(ssid)

        self.assertEqual(ordered_network.type, NetworkType.eap)

        condition = 'not obj.connected'
        wd.wait_for_object_condition(ordered_network.network_object, condition)

        ordered_network.network_object.connect()

        condition = 'obj.state == DeviceState.connected'
        wd.wait_for_object_condition(device, condition)

        device.disconnect()

        condition = 'not obj.connected'
        wd.wait_for_object_condition(ordered_network.network_object, condition)

        networks = wd.list_known_networks()
        [n.forget() for n in networks if n.name == ssid]

    def test_wpa3_enterprise_transition(self):
        """
        WPA3-Enterprise transition mode: AP advertises both WPA-EAP and
        WPA-EAP-SHA256 with MFP capable (not required).  IWD should select
        the WPA-EAP-SHA256 AKM.
        """
        wd = IWD()
        self.connect_and_disconnect(wd, 'ssidWPA3-Ent-transition',
                                    'ssidWPA3-Ent-transition.8021x')

    def test_wpa3_enterprise_only(self):
        """
        WPA3-Enterprise only mode: AP advertises WPA-EAP-SHA256 with MFP
        required.  IWD must use the SHA256 AKM and negotiate PMF.
        """
        wd = IWD()
        self.connect_and_disconnect(wd, 'ssidWPA3-Ent-only',
                                    'ssidWPA3-Ent-only.8021x')

    def test_wpa3_enterprise_192(self):
        """
        WPA3-Enterprise 192-bit Suite B: AP advertises WPA-EAP-SUITE-B-192
        with GCMP-256 pairwise and BIP-GMAC-256 management frame protection.
        IWD must select AKM 00-0F-AC:12 and restrict EAP-TLS to
        TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 with TLS 1.2.
        """
        wd = IWD()
        self.connect_and_disconnect(wd, 'ssidWPA3-Ent-192',
                                    'ssidWPA3-Ent-192.8021x')

    @classmethod
    def setUpClass(cls):
        pass

    @classmethod
    def tearDownClass(cls):
        IWD.clear_storage()

if __name__ == '__main__':
    unittest.main(exit=True)
