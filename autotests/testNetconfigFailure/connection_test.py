#!/usr/bin/python3

import unittest
import sys

sys.path.append('../util')
from iwd import IWD, PSKAgent, NetworkType

class Test(unittest.TestCase):
    def connect_failure(self, ex):
        self.failure_triggered = True

    def test_connection_success(self):
        wd = IWD()

        devices = wd.list_devices(1)
        device = devices[0]

        ordered_network = device.get_ordered_network('ssidTKIP')

        self.assertEqual(ordered_network.type, NetworkType.psk)

        condition = 'not obj.connected'
        wd.wait_for_object_condition(ordered_network.network_object, condition)

        self.failure_triggered = False

        # Set our error handler here so we can check if it fails
        ordered_network.network_object.connect(
            wait=False,
            timeout=10000,
            error_handler=self.connect_failure
        )

        # IWD should attempt to try both BSS's with both failing netconfig.
        # Then the autoconnect list should be exhausted, and IWD should
        # transition to a disconnected state, then proceed to full autoconnect.
        device.wait_for_event("netconfig-failed", timeout=10000)
        device.wait_for_event("netconfig-failed", timeout=10000)
        device.wait_for_event("disconnected")

        device.wait_for_event("autoconnect_full")

        # The connect call should have failed
        self.assertTrue(self.failure_triggered)

        condition = "obj.scanning"
        wd.wait_for_object_condition(device, condition)
        condition = "not obj.scanning"
        wd.wait_for_object_condition(device, condition)

        # IWD should attempt to connect, but it will of course fail again.
        device.wait_for_event("netconfig-failed", timeout=10000)



    @classmethod
    def setUpClass(cls):
        IWD.copy_to_storage("ssidTKIP.psk")

    @classmethod
    def tearDownClass(cls):
        IWD.clear_storage()

if __name__ == '__main__':
    unittest.main(exit=True)
