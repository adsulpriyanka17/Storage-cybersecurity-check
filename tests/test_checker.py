import sys
import importlib
import types
import os
import io
import subprocess
from types import SimpleNamespace

import pytest
import requests
import json


def make_fake_psutil():
    fake = types.SimpleNamespace()
    def disk_partitions(all=False):
        return [SimpleNamespace(device='dev1', mountpoint='/mnt/test', fstype='ext4', opts='rw')]
    def disk_usage(mountpoint):
        return SimpleNamespace(total=100, used=95, free=5, percent=95)
    fake.disk_partitions = disk_partitions
    fake.disk_usage = disk_usage
    return fake


@pytest.fixture(autouse=True)
def reload_checker_with_fake_psutil(monkeypatch, tmp_path):
    # Insert fake psutil before importing module to avoid real dependency
    fake = make_fake_psutil()
    monkeypatch.setitem(sys.modules, 'psutil', fake)
    # Ensure subprocess calls used in tests are safe
    class FakeCompleted:
        def __init__(self, out):
            self.out = out
        def decode(self):
            return self.out
    def fake_check_output(cmd, *args, **kwargs):
        cmd0 = cmd[0] if isinstance(cmd, (list, tuple)) and cmd else cmd
        s = ''
        if 'lsblk' in str(cmd0):
            s = ''
        elif 'vssadmin' in str(cmd0):
            s = 'No items found.'
        elif 'manage-bde' in str(cmd0):
            s = 'No volumes found.'
        elif 'lastlog' in str(cmd0):
            s = 'Username         Port     From             Latest'
        else:
            s = ''
        return s
    monkeypatch.setattr(subprocess, 'check_output', fake_check_output)
    # Reload module under test
    import storage_check.checker as checker
    importlib.reload(checker)
    return checker


def test_get_partitions_and_free_space(reload_checker_with_fake_psutil):
    checker = reload_checker_with_fake_psutil
    parts = checker.get_partitions()
    assert parts
    low = checker.check_free_space(parts, threshold_percent=10)
    assert any(p['mountpoint'] == '/mnt/test' for p in parts)
    assert low, 'Expected low free space to be detected'


def test_find_large_and_old_files(tmp_path, reload_checker_with_fake_psutil):
    checker = reload_checker_with_fake_psutil
    # create files
    small = tmp_path / 'small.txt'
    large = tmp_path / 'large.bin'
    small.write_bytes(b'abc')
    large.write_bytes(b'0' * 1024 * 1024 * 2)  # 2 MB
    # large files threshold 1 MB
    res = checker.find_large_files([str(tmp_path)], size_threshold_bytes=1 * 1024 * 1024)
    assert any('large.bin' in r['path'] for r in res)
    # old file: set mtime to 2 years ago
    old = tmp_path / 'old.txt'
    old.write_text('old')
    old_time = (os.path.getmtime(old) - 2 * 365 * 24 * 3600)
    os.utime(old, (old_time, old_time))
    olds = checker.find_old_files([str(tmp_path)], days_threshold=365)
    assert any('old.txt' in r['path'] for r in olds)


def test_check_encryption_snapshot_and_nfs(reload_checker_with_fake_psutil, monkeypatch):
    checker = reload_checker_with_fake_psutil
    # Force linux-like behavior
    monkeypatch.setattr(sys, 'platform', 'linux')
    monkeypatch.setattr(os.path, 'exists', lambda p: False)
    monkeypatch.setattr('shutil.which', lambda name: False)
    enc = checker.check_encryption()
    assert 'available' in enc
    snap = checker.check_snapshot_policy()
    assert 'available' in snap
    nfs = checker.check_nfs_settings()
    assert 'available' in nfs


def test_check_weak_unused_and_audit(reload_checker_with_fake_psutil, monkeypatch):
    checker = reload_checker_with_fake_psutil
    monkeypatch.setattr(sys, 'platform', 'linux')
    # Mock /etc/shadow not present
    monkeypatch.setattr(os.path, 'exists', lambda p: False)
    wp = checker.check_weak_passwords()
    assert 'available' in wp
    ua = checker.check_unused_accounts()
    assert 'available' in ua
    al = checker.check_audit_logs_enabled()
    assert 'available' in al


def test_ontap_checks(monkeypatch, reload_checker_with_fake_psutil):
    checker = reload_checker_with_fake_psutil

    def fake_get(url, auth=None, params=None, verify=True, timeout=10):
        class FakeResp:
            def __init__(self, data):
                self._data = data
                self.text = json.dumps(data)
                self.status_code = 200
            def raise_for_status(self):
                if self.status_code >= 400:
                    raise requests.HTTPError("status")
            def json(self):
                return self._data

        if url.endswith('/api/storage/volumes'):
            return FakeResp({'records': [{'name': 'vol1', 'encrypted': True}, {'name': 'vol2', 'encrypted': False}]})
        if url.endswith('/api/snapshot/policies'):
            return FakeResp({'records': [{'name': 'daily'}, {'name': 'weekly'}]})
        if url.endswith('/api/credentials/users'):
            return FakeResp({'records': [{'username': 'admin', 'last_login': '2026-01-01T00:00:00Z'}, {'username': 'user', 'last_login': None}]})
        if url.endswith('/api/protocols/smb/settings'):
            return FakeResp({'server_signing': True})
        if url.endswith('/api/protocols/nfs/settings'):
            return FakeResp({'security': 'sys,krb5'})
        if url.endswith('/api/logging/audit'):
            return FakeResp({'enabled': True})
        return FakeResp({})

    monkeypatch.setattr(requests, 'get', fake_get)
    report = checker.run_checks(ontap_host='https://ontap.example', ontap_user='u', ontap_pass='p', ontap_verify=False)
    assert 'ontap' in report
    ont = report['ontap']
    assert ont['encryption']['volumes'][0]['name'] == 'vol1'
    assert ont['snapshot_policy']['policies']
    assert any(u['name'] == 'admin' for u in ont['accounts']['users'])
    assert ont['smb_signing']['available'] is True
    assert ont['nfs']['available'] is True
    assert ont['audit']['available'] is True