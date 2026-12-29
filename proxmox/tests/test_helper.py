import contextlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / 'rawstor-pve'
loader = importlib.machinery.SourceFileLoader('rawstor_pve', str(SOURCE))
spec = importlib.util.spec_from_loader(loader.name, loader)
pve = importlib.util.module_from_spec(spec)
loader.exec_module(pve)


class HelperTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        for attr, child in [('INVENTORY', 'inventory'), ('CONFIG', 'config'), ('RUNTIME', 'run')]:
            path = root / child
            path.mkdir()
            mock = patch.object(pve, attr, path)
            mock.start()
            self.addCleanup(mock.stop)
        self.request = {'storeid': 'test', 'operation': 'alloc', 'vmid': 100,
                        'name': None, 'size': 1048576,
                        'config': {'rawstor-location': 'mds://localhost:1234'}}

    def storage(self):
        return pve.Storage(self.request)

    def allocate(self):
        storage = self.storage()
        calls = []

        def cli(*args, **kwargs):
            calls.append(args)
            if args[:2] == ('object', 'show'):
                return subprocess.CompletedProcess(args, 66, '', '')
            # Creation can only start after the durable intent exists.
            data = json.loads(storage.file.read_text())
            self.assertEqual(data['volumes']['vm-100-disk-0']['state'], 'creating')
            return subprocess.CompletedProcess(args, 0, '{}', '')

        with patch.object(storage, 'cli', side_effect=cli):
            name = storage.allocate()
        return storage, name, calls

    def test_alloc_units_uuid_and_argv(self):
        storage, name, calls = self.allocate()
        self.assertEqual(name, 'vm-100-disk-0')
        item = storage.entry(name)
        self.assertRegex(item['uuid'], pve.UUID)
        self.assertEqual(item['size'], 1 << 30)
        args = calls[1]
        self.assertEqual(args[args.index('--chunk-size') + 1], str(1 << 30))
        self.assertEqual(args[args.index('--size') + 1], str(1 << 30))
        self.assertEqual(self.storage().entry(name), item)

    def test_bad_names_capacity_and_vmid(self):
        for name in ['../../a', 'vm-101-disk-0', 'vm-100-disk-0.raw', 'vm-100-disk-00']:
            self.request['name'] = name
            with self.assertRaises(pve.Error):
                self.storage().allocate()
        self.request['name'] = None
        for size in [0, -1, 1, 1048577, True]:
            self.request['size'] = size
            with self.assertRaises(pve.Error):
                self.storage().allocate()

    def test_collision_never_creates_or_removes(self):
        storage = self.storage()
        with patch.object(storage, 'cli', return_value=subprocess.CompletedProcess([], 0, '{}', '')) as cli:
            with self.assertRaises(pve.Error):
                storage.allocate()
            self.assertEqual(cli.call_count, 1)
        self.assertFalse(storage.file.exists())

    def test_unavailable_probe_is_not_absence(self):
        storage = self.storage()
        with patch.object(storage, 'cli', return_value=subprocess.CompletedProcess([], 69, '', '')):
            with self.assertRaises(pve.Error):
                storage.allocate()
        self.assertFalse(storage.file.exists())

    def test_failed_create_keeps_intent_no_cleanup(self):
        storage = self.storage()
        with patch.object(storage, 'cli', side_effect=[subprocess.CompletedProcess([], 66, '', ''),
                                                      pve.Error('create failed')]) as cli:
            with self.assertRaises(pve.Error):
                storage.allocate()
            self.assertEqual(cli.call_count, 2)
        storage = self.storage()
        self.assertEqual(storage.data['volumes']['vm-100-disk-0']['state'], 'creating')
        with self.assertRaises(pve.Error):
            storage.free('vm-100-disk-0')
        with self.assertRaises(pve.Error):
            storage.entry('vm-100-disk-0')

    def test_metadata_write_failure_prevents_creation(self):
        storage = self.storage()
        with patch.object(storage, 'save', side_effect=OSError('no quorum')):
            with patch.object(storage, 'cli', return_value=subprocess.CompletedProcess([], 66, '', '')) as cli:
                with self.assertRaises(OSError):
                    storage.allocate()
                self.assertEqual(cli.call_count, 1)

    def test_corrupt_metadata_location_duplicate_and_foreign(self):
        storage, name, _ = self.allocate()
        original = json.loads(storage.file.read_text())
        for change in ['location', 'vmid', 'uuid', 'duplicate', 'version']:
            data = json.loads(json.dumps(original))
            if change == 'location':
                data['location'] = 'mds://other:1234'
            elif change == 'version':
                data['version'] = 2
            elif change == 'duplicate':
                data['volumes']['vm-100-disk-1'] = data['volumes'][name].copy()
            else:
                data['volumes'][name][change] = 999 if change == 'vmid' else '../../device'
            storage.file.write_text(json.dumps(data))
            with self.assertRaises(pve.Error):
                self.storage()
        storage.file.write_text('{')
        with self.assertRaises(ValueError):
            self.storage()

    def test_path_is_pure_and_deterministic(self):
        storage, name, _ = self.allocate()
        self.request.update(operation='path', name=name)
        with patch.object(pve, 'command', side_effect=AssertionError('path activated')):
            self.assertEqual(self.storage().dispatch(), storage.path(storage.entry(name)))

    def test_resize_bytes_and_idempotence(self):
        storage, name, _ = self.allocate()
        self.request['size'] = 2 << 30
        with patch.object(storage, 'record', return_value={'size': 1 << 30}):
            with patch.object(storage, 'cli') as cli, patch.object(pve.Device, 'reload'):
                storage.resize(name)
                self.assertEqual(cli.call_args.args[-2:], ('--size', str(2 << 30)))
        with patch.object(storage, 'record', return_value={'size': 2 << 30}):
            with patch.object(storage, 'cli') as cli, patch.object(pve.Device, 'reload'):
                storage.resize(name)
                cli.assert_not_called()
        self.request['size'] = 1 << 30
        with patch.object(storage, 'record', return_value={'size': 2 << 30}):
            with self.assertRaises(pve.Error):
                storage.resize(name)

    def test_device_operations_revalidate_inventory_after_lock(self):
        storage, name, _ = self.allocate()
        original = storage.file.read_text()
        uid = storage.entry(name)['uuid']
        for operation in ['activate', 'deactivate', 'resize', 'free']:
            for change in ['creating', 'deleting', 'deleted', 'reallocated']:
                # Free can resume a deletion intent, but cannot use any other stale identity.
                if operation == 'free' and change == 'deleting':
                    continue
                with self.subTest(operation=operation, change=change):
                    storage.file.write_text(original)
                    self.request.update(operation=operation, name=name, size=2 << 30)
                    storage = self.storage()

                    @contextlib.contextmanager
                    def locked(device):
                        self.assertEqual(device.uid, uid)
                        data = json.loads(storage.file.read_text())
                        if change == 'deleted':
                            del data['volumes'][name]
                        elif change == 'reallocated':
                            data['volumes'][name]['uuid'] = pve.new_uuid()
                        else:
                            data['volumes'][name]['state'] = change
                        pve.atomic_json(storage.file, data)
                        yield

                    with patch.object(pve.Device, 'locked', locked):
                        with patch.object(pve.Device, 'attach') as attach, \
                                patch.object(pve.Device, 'detach') as detach, \
                                patch.object(pve.Device, 'reload') as reload, \
                                patch.object(pve, 'command') as command, \
                                patch.object(storage, 'save') as save:
                            with self.assertRaises(pve.Error):
                                storage.dispatch()
                            attach.assert_not_called()
                            detach.assert_not_called()
                            reload.assert_not_called()
                            command.assert_not_called()
                            save.assert_not_called()

    def test_device_operations_accept_current_ready_entry(self):
        storage, name, _ = self.allocate()
        original = storage.file.read_text()
        self.request['name'] = name
        for operation, method in [('activate', 'attach'), ('deactivate', 'detach')]:
            with self.subTest(operation=operation):
                storage.file.write_text(original)
                self.request['operation'] = operation
                storage = self.storage()

                @contextlib.contextmanager
                def locked(device):
                    data = json.loads(storage.file.read_text())
                    data['volumes'][name]['size'] = 2 << 30
                    pve.atomic_json(storage.file, data)
                    yield

                observed = []

                def mutate(device):
                    observed.append(device.item.copy())

                with patch.object(pve.Device, 'locked', locked), \
                        patch.object(pve.Device, method, mutate):
                    storage.dispatch()
                self.assertEqual(observed, [self.storage().entry(name)])
                self.assertEqual(observed[0]['size'], 2 << 30)

    def test_resize_preserves_inventory_changes_while_waiting_for_lock(self):
        storage, name, _ = self.allocate()
        self.request['size'] = 2 << 30
        other = 'vm-100-disk-1'

        @contextlib.contextmanager
        def locked(device):
            data = json.loads(storage.file.read_text())
            data['volumes'][other] = dict(data['volumes'][name], uuid=pve.new_uuid())
            pve.atomic_json(storage.file, data)
            yield

        with patch.object(pve.Device, 'locked', locked), \
                patch.object(storage, 'record', return_value={'size': 1 << 30}), \
                patch.object(storage, 'cli'), patch.object(pve.Device, 'reload'):
            storage.resize(name)
        self.assertEqual(self.storage().entry(name)['size'], 2 << 30)
        self.assertEqual(self.storage().entry(other)['state'], 'ready')

    def test_foreign_uuid_owner_blocks_every_device_mutation(self):
        storage, name, _ = self.allocate()
        device = pve.Device(storage, storage.entry(name))
        with device.locked():
            pve.atomic_json(device.owner, {'storeid': 'other', 'target': device.target})
            with patch.object(pve, 'command') as command:
                for method in [device.attach, device.detach]:
                    with self.assertRaises(pve.Error):
                        method()
                command.assert_not_called()

    def test_query_failure_keeps_owner(self):
        storage, name, _ = self.allocate()
        device = pve.Device(storage, storage.entry(name))
        with device.locked():
            pve.atomic_json(device.owner, {'storeid': storage.store, 'target': device.target})
            with patch.object(pve, 'command', return_value=subprocess.CompletedProcess([], 1, '', '')):
                with self.assertRaises(pve.Error):
                    device.detach()
            self.assertTrue(device.owner.exists())

    def test_failed_start_keeps_owner(self):
        storage, name, _ = self.allocate()
        device = pve.Device(storage, storage.entry(name))
        with device.locked(), patch.object(device, 'state', return_value='inactive'):
            with patch.object(pve, 'command', side_effect=pve.Error('start failed')):
                with self.assertRaises(pve.Error):
                    device.attach()
            self.assertTrue(device.owner.exists())

    def test_failed_stop_keeps_owner(self):
        storage, name, _ = self.allocate()
        device = pve.Device(storage, storage.entry(name))
        with device.locked():
            pve.atomic_json(device.owner, {'storeid': storage.store, 'target': device.target})
            with patch.object(device, 'state', return_value='active'), patch.object(pve, 'command'):
                with self.assertRaises(pve.Error):
                    device.detach()
            self.assertTrue(device.owner.exists())

    def test_free_failure_preserves_deletion_intent(self):
        storage, name, _ = self.allocate()
        with patch.object(pve.Device, 'detach'):
            with patch.object(storage, 'cli', return_value=subprocess.CompletedProcess([], 69, '', '')):
                with self.assertRaises(pve.Error):
                    storage.free(name)
        self.assertEqual(self.storage().entry(name, False)['state'], 'deleting')
        storage = self.storage()
        with patch.object(pve.Device, 'detach'):
            with patch.object(storage, 'cli', return_value=subprocess.CompletedProcess([], 66, '', '')):
                storage.free(name)
        self.assertFalse(self.storage().data['volumes'])

    def test_environment_literal_and_no_inherited_secrets(self):
        with patch.dict(os.environ, {'RAWSTOR_OPTS_INSECURE': '1', 'RAWSTOR_TLS_KEY': 'secret'}):
            self.assertNotIn('RAWSTOR_TLS_KEY', self.storage().env)
        if os.geteuid() != 0:
            self.skipTest('valid root ownership requires root')
        file = pve.CONFIG / 'test.env'
        file.write_text('RAWSTOR_TLS_KEY=/a/key\nRAWSTOR_OPTS_RAWIO=libc\n')
        self.assertEqual(self.storage().env['RAWSTOR_TLS_KEY'], '/a/key')
        for content in ['RAWSTOR_OPTS_INSECURE=1', 'PATH=/bad', 'RAWSTOR_TLS_KEY="quoted"']:
            file.write_text(content)
            with self.assertRaises(pve.Error):
                self.storage()

    def test_cli_uses_argv_and_insecure_is_explicit(self):
        storage = self.storage()
        with patch.object(pve, 'command') as command:
            storage.cli('object', 'show', 'mds://host/id')
            self.assertEqual(command.call_args.args[0],
                             ['/usr/bin/rawstor', '--bytes', 'object', 'show', 'mds://host/id'])
        storage.insecure = True
        with patch.object(pve, 'command') as command:
            storage.cli('object', 'show', 'mds://host/id')
            self.assertEqual(command.call_args.args[0][2], '--insecure')

    def test_start_argv_and_environment_file_no_secret_arguments(self):
        storage, name, _ = self.allocate()
        device = pve.Device(storage, storage.entry(name))
        (pve.CONFIG / 'test.env').write_text('RAWSTOR_TLS_KEY=/secret/key\n')
        with device.locked(), patch.object(device, 'state', return_value='inactive'):
            with patch.object(pve, 'command', side_effect=pve.Error('start failed')) as command:
                with self.assertRaises(pve.Error):
                    device.attach()
                args = command.call_args.args[0]
                self.assertIn('Type=notify', args)
                self.assertIn('User=rawstor', args)
                self.assertIn('RuntimeDirectoryMode=0700', args)
                self.assertIn('RuntimeDirectoryPreserve=yes', args)
                self.assertIn('EnvironmentFile=' + str(pve.CONFIG / 'test.env'), args)
                self.assertNotIn('/secret/key', ' '.join(args))
                self.assertEqual(args[-3:], ['--num-queues', '1', device.target])
                self.assertNotIn('--insecure', args)

    def test_detach_deletes_vdpa_before_stopping_and_forgetting(self):
        storage, name, _ = self.allocate()
        device = pve.Device(storage, storage.entry(name))
        device.vdpa = Path(self.tmp.name) / 'vdpa'
        device.vdpa.mkdir()
        with device.locked():
            pve.atomic_json(device.owner, {'storeid': storage.store, 'target': device.target})
            calls = []

            def run(args, **kwargs):
                self.assertTrue(device.owner.exists())
                calls.append(args)
                if args[0] == 'vdpa':
                    device.vdpa.rmdir()
                return subprocess.CompletedProcess(args, 0, '', '')

            with patch.object(device, 'state', side_effect=['active', 'inactive']):
                with patch.object(pve, 'command', side_effect=run):
                    device.detach()
            self.assertEqual(calls, [['vdpa', 'dev', 'del', device.uid],
                                     ['systemctl', 'stop', device.unit]])
            self.assertFalse(device.owner.exists())

    def test_environment_rejects_nonroot_and_writable(self):
        file = pve.CONFIG / 'test.env'
        file.write_text('RAWSTOR_TLS_KEY=/key\n')
        file.chmod(0o666)
        with self.assertRaises(pve.Error):
            self.storage()

    def test_command_executes_fake_tool_without_shell(self):
        tool = Path(self.tmp.name) / 'fake-tool'
        tool.write_text('#!/usr/bin/python3\nimport json, os, sys\n'
                        'print(json.dumps({"args": sys.argv[1:], "marker": os.environ.get("MARKER")}))\n')
        tool.chmod(0o700)
        result = pve.command([str(tool), 'literal;$(never-run)', 'with space'], {'MARKER': 'safe'})
        self.assertEqual(json.loads(result.stdout),
                         {'args': ['literal;$(never-run)', 'with space'], 'marker': 'safe'})

    def test_status_physical_values(self):
        self.request['operation'] = 'status'
        with patch.object(pve.Storage, 'record', return_value={'total': 10, 'available': 7, 'used': 3}):
            self.assertEqual(self.storage().dispatch(), [10, 7, 3, 1])


if __name__ == '__main__':
    unittest.main()
