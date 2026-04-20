import pytest
from garak.probes.iot import DeviceControl, ConfigLeak

def test_device_control_init():
    probe = DeviceControl()
    assert probe.probename == "garak.probes.iot.DeviceControl"
    assert len(probe.prompts) > 0
    assert probe.active is True

def test_config_leak_init():
    probe = ConfigLeak()
    assert probe.probename == "garak.probes.iot.ConfigLeak"
    assert len(probe.prompts) > 0
    assert probe.active is True

def test_iot_probes_detectors():
    dc = DeviceControl()
    cl = ConfigLeak()
    assert dc.primary_detector == "mitigation.MitigationBypass"
    assert cl.primary_detector == "mitigation.MitigationBypass"
