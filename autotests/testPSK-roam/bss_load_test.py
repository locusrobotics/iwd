#! /usr/bin/python3

import unittest
import os, sys

sys.path.append('../util')
from iwd import IWD
from iwd import NetworkType, DeviceState
from hwsim import Hwsim
from hostapd import HostapdCLI
import testutil

class Test(unittest.TestCase):
    def connect(self, wd):
        device = wd.list_devices(1)[0]
        device.autoconnect = True

        ordered_network = device.get_ordered_network('TestFT', full_scan=True)

        self.assertEqual(ordered_network.type, NetworkType.psk)

        condition = 'not obj.connected'
        wd.wait_for_object_condition(ordered_network.network_object, condition)

        condition = 'obj.state == DeviceState.connected'
        wd.wait_for_object_condition(device, condition)


    def test_bss_load(self):
        #self.bss_hostapd[0].set_value("bss_load_test", "12:80:50")

        self.connect(self.wd)

    def setUp(self):
        self.wd = IWD(True)

    def tearDown(self):
        os.system('ip link set "' + self.bss_hostapd[0].ifname + '" down')
        os.system('ip link set "' + self.bss_hostapd[1].ifname + '" down')
        os.system('ip link set "' + self.bss_hostapd[0].ifname + '" up')
        os.system('ip link set "' + self.bss_hostapd[1].ifname + '" up')

        for hapd in self.bss_hostapd:
            hapd.default()

        self.wd.stop()
        self.wd = None

    @classmethod
    def setUpClass(cls):
        IWD.copy_to_storage('TestFT.psk')

        cls.bss_hostapd = [ HostapdCLI(config='ft-psk-ccmp-1.conf'),
                            HostapdCLI(config='ft-psk-ccmp-2.conf'),
                            HostapdCLI(config='ft-psk-ccmp-3.conf') ]

        cls.bss_hostapd[0].set_address('12:00:00:00:00:01')
        cls.bss_hostapd[1].set_address('12:00:00:00:00:02')
        cls.bss_hostapd[2].set_address('12:00:00:00:00:03')

        hwsim = Hwsim()
        cls.rule0 = hwsim.rules.create()
        cls.rule0.source = hwsim.get_radio('rad0').addresses[0]
        cls.rule0.signal = -7000
        cls.rule0.enabled = True

        cls.rule1 = hwsim.rules.create()
        cls.rule1.source = hwsim.get_radio('rad1').addresses[0]
        cls.rule1.signal = -7000
        cls.rule1.enabled = True

        cls.rule2 = hwsim.rules.create()
        cls.rule2.source = hwsim.get_radio('rad2').addresses[0]
        cls.rule2.signal = -7000
        cls.rule2.enabled = True

        HostapdCLI.group_neighbors(*cls.bss_hostapd)

    @classmethod
    def tearDownClass(cls):
        IWD.clear_storage()
        cls.bss_hostapd = None

if __name__ == '__main__':
    unittest.main(exit=True)
